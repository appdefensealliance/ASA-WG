# Cloud App and Config Profile — AWS Test Guide

> Part of the [ADA Cloud App and Config Profile](../Cloud%20App%20and%20Config%20Specification.md). See the [Test Guide index](../Cloud%20App%20and%20Config%20Test%20Guide.md) for all supported cloud providers, and [`CHANGELOG.md`](../../CHANGELOG.md) for version history.

# Table of Contents

[1 Compute](#1-compute)

[1.2 Ensure Authorized Software is Currently Supported](#12-ensure-authorized-software-is-currently-supported)

[1.2.1 Ensure that all AWS Lambda functions are configured to use a current (not deprecated) runtime](#121-ensure-that-all-aws-lambda-functions-are-configured-to-use-a-current-not-deprecated-runtime)

[2 Identity and Access Management](#2-identity-and-access-management)

[2.2 Designate Personnel to Manage Incident Handling](#22-designate-personnel-to-manage-incident-handling)

[2.2.1 Ensure a support role has been created to manage incidents with AWS Support](#221-ensure-a-support-role-has-been-created-to-manage-incidents-with-aws-support)

[2.3 Establish and Maintain Contact Information for Reporting Security Incidents](#23-establish-and-maintain-contact-information-for-reporting-security-incidents)

[2.3.1 Maintain current contact details](#231-maintain-current-contact-details)

[2.3.2 Ensure security contact information is registered](#232-ensure-security-contact-information-is-registered)

[2.7 Configure Data Access Control Lists](#27-configure-data-access-control-lists)

[2.7.1 Ensure no 'root' user account access key exists](#271-ensure-no-root-user-account-access-key-exists)

[2.7.2 REMOVED — Retired in CIS v7.0.0](#272-removed--retired-in-cis-v700)

[2.7.3 Ensure IAM policies that allow full "\*:\*" administrative privileges are not attached](#273-ensure-iam-policies-that-allow-full--administrative-privileges-are-not-attached)

[2.7.7 Ensure access to AWSCloudShellFullAccess is restricted](#277-ensure-access-to-awscloudshellfullaccess-is-restricted)

[2.7.8 Ensure AWS resource policies do not allow unrestricted access using "Principal": "*"](#278-ensure-aws-resource-policies-do-not-allow-unrestricted-access-using-principal)

[2.8 Establish and Maintain a Secure Configuration Process](#28-establish-and-maintain-a-secure-configuration-process)

[2.8.2 Ensure IAM password policy requires minimum length of 14 or greater](#282-ensure-iam-password-policy-requires-minimum-length-of-14-or-greater)

[2.8.3 REMOVED — Retired in CIS v7.0.0](#283-removed--retired-in-cis-v700)

[2.8.4 Ensure access keys are rotated every 90 days or less](#284-ensure-access-keys-are-rotated-every-90-days-or-less)

[2.8.5 Ensure that all expired SSL/TLS certificates stored in AWS IAM are removed](#285-ensure-that-all-expired-ssltls-certificates-stored-in-aws-iam-are-removed)

[2.9 Use Unique Passwords](#29-use-unique-passwords)

[2.9.1 Ensure IAM password policy prevents password reuse](#291-ensure-iam-password-policy-prevents-password-reuse)

[2.10 Disable Dormant Accounts](#210-disable-dormant-accounts)

[2.10.1 Ensure credentials unused for 45 days or greater are disabled](#2101-ensure-credentials-unused-for-45-days-or-greater-are-disabled)

[2.11 Restrict Administrator Privileges to Dedicated Administrator Accounts](#211-restrict-administrator-privileges-to-dedicated-administrator-accounts)

[2.11.1 Eliminate use of the 'root' user for administrative and daily tasks](#2111-eliminate-use-of-the-root-user-for-administrative-and-daily-tasks)

[2.14 Require MFA for Externally-Exposed Applications](#214-require-mfa-for-externally-exposed-applications)

[2.14.9 Ensure MFA is enabled for all IAM users that have a console password](#2149-ensure-mfa-is-enabled-for-all-iam-users-that-have-a-console-password)

[2.16 Require MFA for Administrative Access](#216-require-mfa-for-administrative-access)

[2.16.1 Ensure MFA is enabled for the 'root' user account](#2161-ensure-mfa-is-enabled-for-the-root-user-account)

[2.18 Define and Maintain Role-Based Access Control](#218-define-and-maintain-role-based-access-control)

[2.18.1 Ensure IAM Users Receive Permissions Only Through Groups](#2181-ensure-iam-users-receive-permissions-only-through-groups)

[3 Logging and Monitoring](#3-logging-and-monitoring)

[3.4 Log Confidential Data Access](#34-log-confidential-data-access)

[3.4.1 Ensure S3 bucket access logging is enabled on the CloudTrail S3 bucket](#341-ensure-s3-bucket-access-logging-is-enabled-on-the-cloudtrail-s3-bucket)

[3.5 Configure Data Access Control Lists](#35-configure-data-access-control-lists)

[3.5.1 REMOVED — Retired in CIS v7.0.0](#351-removed--retired-in-cis-v700)

[3.8 Perform Automated Vulnerability Scans of Internal Enterprise Assets](#38-perform-automated-vulnerability-scans-of-internal-enterprise-assets)

[3.8.2 Ensure that IAM External Access Analyzer is enabled for all regions](#382-ensure-that-iam-external-access-analyzer-is-enabled-for-all-regions)

[3.9 Conduct Audit Log Reviews](#39-conduct-audit-log-reviews)

[3.9.1 Ensure management console sign-in without MFA is monitored](#391-ensure-management-console-sign-in-without-mfa-is-monitored)

[3.9.2 Ensure usage of 'root' account is monitored](#392-ensure-usage-of-root-account-is-monitored)

[3.9.3 Ensure IAM policy changes are monitored](#393-ensure-iam-policy-changes-are-monitored)

[3.9.4 Ensure CloudTrail configuration changes are monitored](#394-ensure-cloudtrail-configuration-changes-are-monitored)

[3.9.5 Ensure S3 bucket policy changes are monitored](#395-ensure-s3-bucket-policy-changes-are-monitored)

[3.9.6 Ensure changes to network gateways are monitored](#396-ensure-changes-to-network-gateways-are-monitored)

[3.9.7 Ensure route table changes are monitored](#397-ensure-route-table-changes-are-monitored)

[3.9.8 Ensure VPC changes are monitored](#398-ensure-vpc-changes-are-monitored)

[3.9.9 Ensure AWS Organizations changes are monitored](#399-ensure-aws-organizations-changes-are-monitored)

[3.9.12 Ensure security group changes are monitored](#3912-ensure-security-group-changes-are-monitored)

[3.9.13 Ensure Network Access Control Lists (NACL) changes are monitored](#3913-ensure-network-access-control-lists-nacl-changes-are-monitored)

[3.10 Collect Audit Logs](#310-collect-audit-logs)

[3.10.6 Ensure That Audit Logs are retained for a Minimum of 90 Days](#3106-ensure-that-audit-logs-are-retained-for-a-minimum-of-90-days)

[3.11 Collect Detailed Audit Logs](#311-collect-detailed-audit-logs)

[3.11.1 Ensure CloudTrail is enabled in all regions](#3111-ensure-cloudtrail-is-enabled-in-all-regions)

[3.11.2 REMOVED — Retired in CIS v7.0.0](#3112-removed--retired-in-cis-v700)

[3.11.18 Ensure all AWS-managed web front-end services have access logging enabled](#31118-ensure-all-aws-managed-web-front-end-services-have-access-logging-enabled)

[4 Networking](#4-networking)

[4.2 Establish and Maintain a Secure Configuration Process for Network Infrastructure](#42-establish-and-maintain-a-secure-configuration-process-for-network-infrastructure)

[4.2.5 Ensure that EC2 Metadata Service only allows IMDSv2](#425-ensure-that-ec2-metadata-service-only-allows-imdsv2)

[4.3 Implement and Manage a Firewall on Servers](#43-implement-and-manage-a-firewall-on-servers)

[4.3.5 REMOVED — Withdrawn in favor of 4.3.6 and 4.3.7](#435-removed--withdrawn-in-favor-of-436-and-437)

[4.3.6 Ensure no security groups allow ingress from 0.0.0.0/0 to remote server administration ports](#436-ensure-no-security-groups-allow-ingress-from-00000-to-remote-server-administration-ports)

[4.3.7 Ensure no security groups allow ingress from ::/0 to remote server administration ports](#437-ensure-no-security-groups-allow-ingress-from-0-to-remote-server-administration-ports)

[4.3.8 Ensure CIFS access is restricted to trusted networks to prevent unauthorized access](#438-ensure-cifs-access-is-restricted-to-trusted-networks-to-prevent-unauthorized-access)

[5 Storage](#5-storage)

[5.4 Encrypt Confidential Data at Rest](#54-encrypt-confidential-data-at-rest)

[5.4.1 Ensure EBS Volume Encryption is Enabled in all Regions](#541-ensure-ebs-volume-encryption-is-enabled-in-all-regions)

[5.4.2 Ensure that encryption is enabled for EFS file systems](#542-ensure-that-encryption-is-enabled-for-efs-file-systems)

[5.5 Configure Data Access Control Lists](#55-configure-data-access-control-lists)

[5.5.1 Ensure that S3 Buckets are configured with 'Block public access (bucket settings)'](#551-ensure-that-s3-buckets-are-configured-with-block-public-access-bucket-settings)

[6 Database Services](#6-database-services)

[6.1 Use Standard Hardening Configuration Templates for Application Infrastructure](#61-use-standard-hardening-configuration-templates-for-application-infrastructure)

[6.1.2 Ensure Multi-AZ deployments are used for enhanced availability in Amazon RDS](#612-ensure-multi-az-deployments-are-used-for-enhanced-availability-in-amazon-rds)

[6.4 Encrypt Confidential Data at Rest](#64-encrypt-confidential-data-at-rest)

[6.4.1 Ensure that encryption-at-rest is enabled for RDS Instances](#641-ensure-that-encryption-at-rest-is-enabled-for-rds-instances)

[6.5 Configure Data Access Control Lists](#65-configure-data-access-control-lists)

[6.5.1 Ensure that public access is not given to RDS Instance](#651-ensure-that-public-access-is-not-given-to-rds-instance)

[6.12 Perform Automated Application Patch Management](#612-perform-automated-application-patch-management)

[6.12.1 Ensure Auto Minor Version Upgrade feature is Enabled for RDS Instances](#6121-ensure-auto-minor-version-upgrade-feature-is-enabled-for-rds-instances)

[6.15 Collect Detailed Audit Logs](#615-collect-detailed-audit-logs)

[6.15.8 Database logging should be enabled](#6158-database-logging-should-be-enabled)


# Overview

This document provides test procedures, evidence requirements, and verification criteria for the ADA Cloud App and Config Profile requirements applicable to Amazon Web Services (AWS). It emphasizes foundational, testable, and architecture-agnostic settings suitable for applications that process non-public data such as user data, user device data, company data, credentials, keys, or other types of confidential information.

# Applicability

This document is intended for system and application administrators, security specialists, auditors, help desk, platform deployment, and/or DevOps personnel who plan to develop, deploy, assess, or secure solutions in the cloud.

# Acknowledgements

This test guide builds upon the work of the Center for Internet Security (CIS), specifically:

1. [CIS Amazon Web Services Foundations Benchmark v7.0.0](https://workbench.cisecurity.org/benchmarks/14207)

# 1 Compute
## 1.2 Ensure Authorized Software is Currently Supported

### Description

Ensure that only currently supported software is designated as authorized in the software inventory for enterprise assets. If software is unsupported, yet necessary for the fulfillment of the enterprise’s mission, document an exception detailing mitigating controls and residual risk acceptance. For any unsupported software without an exception documentation, designate as unauthorized. Review the software list to verify software support at least monthly, or more frequently.


### Rationale

When software ceases to be supported, the maintainer of that software will no longer issue patches to remediate security vulnerabilities that are discovered in it. This leaves any organization relying on that software at a high risk of a security incident.


### Audit

---

### 1.2.1 Ensure that all AWS Lambda functions are configured to use a current (not deprecated) runtime
**Platform:** AWS

**Rationale:** Newer versions may contain security enhancements and additional functionality. Using the latest software version is recommended in order to take advantage of enhancements and new capabilities. With each software installation, organizations need to determine if a given update meets their requirements. They must also verify the compatibility and support provided for any additional software against the update revision that is selected.

**External Reference:** CIS Controls v8, Section 2.1, [AWS Security Hub Lambda.2](https://docs.aws.amazon.com/securityhub/latest/userguide/lambda-controls.html#lambda-2)

**Evidence**

**From Command Line:**



1. For each [deprecated runtime](https://docs.aws.amazon.com/lambda/latest/dg/lambda-runtimes.html#runtimes-deprecated) according to the AWS documentation
2. Use the `list-functions` command to query for the existence of any lambda function in each in-use region that uses the runtime:


```
aws lambda list-functions --function-version ALL --region <region> --output text --query "Functions[?Runtime=='<RUNTIME_IDENTIFIER>'].FunctionArn"
```


**Using Trusted Advisor**

This procedure can be used if Trusted Advisor is enabled in the tenant.



1. Open the AWS Console
2. Go to Trusted Advisor
3. Open the Recommendations > Security section
4. Search by keyword “lambda”
5. Open the section entitled “AWS Lambda Functions Using Deprecated Runtimes”
6. If there are any lambda functions listed in the table contained within this section, this requirement is not met

**Verification**

Evidence or test output indicates that no Lambda function is configured to use a deprecated runtime (i.e, a runtime that appears in the “Deprecated runtimes” section of [the AWS documentation)](https://docs.aws.amazon.com/lambda/latest/dg/lambda-runtimes.html#runtimes-deprecated).

# 2 Identity and Access Management
## 2.2 Designate Personnel to Manage Incident Handling

### Description

Designate one key person, and at least one backup, who will manage the enterprise’s incident handling process. Management personnel are responsible for the coordination and documentation of incident response and recovery efforts and can consist of employees internal to the enterprise, third-party vendors, or a hybrid approach. If using a third-party vendor, designate at least one person internal to the enterprise to oversee any third-party work. Review annually, or when significant enterprise changes occur that could impact this Safeguard.


### Rationale

Without an incident response plan, an enterprise may not discover an attack in the first place, or, if the attack is detected, the enterprise may not follow good procedures to contain damage, eradicate the attacker’s presence, and recover in a secure fashion.


### Audit

---

### 2.2.1 Ensure a support role has been created to manage incidents with AWS Support
**Platform:** AWS

**Rationale:** By implementing least privilege for access control, an IAM Role will require an appropriate IAM Policy to allow Support Center Access in order to manage Incidents with AWS Support.

**External Reference:** CIS Amazon Web Services Foundations Benchmark v7.0.0, Section 2.15

**Evidence**

**From Command Line:**


1. Check if the 'AWSSupportAccess' policy is attached to any role:


```
aws iam list-entities-for-policy --policy-arn arn:aws:iam::aws:policy/AWSSupportAccess

```


2. In the output, ensure that `PolicyRoles` is not empty (example: \"PolicyRoles\": []).

If it returns empty then refer to the remediation in the CIS Benchmark.

**Verification**

Evidence or test output indicates that a support role has been created to manage incidents with AWS Support.

## 2.3 Establish and Maintain Contact Information for Reporting Security Incidents

### Description

Establish and maintain contact information for parties that need to be informed of security incidents. Contacts may include internal staff, third-party vendors, law enforcement, cyber insurance providers, relevant government agencies, Information Sharing and Analysis Center (ISAC) partners, or other stakeholders. Verify contacts annually to ensure that information is up-to-date.


### Rationale

As time goes by -- and processes and people change within an organization -- it's important to keep contact information up to date so that information about a security incident reaches the right individuals promptly.


### Audit

---

### 2.3.1 Maintain current contact details
**Platform:** AWS

**Rationale:** If an AWS account is observed to be behaving in a prohibited or suspicious manner, AWS will attempt to contact the account owner by email and phone using the contact details listed. If this is unsuccessful and the account behavior needs urgent mitigation, proactive measures may be taken, including throttling of traffic between the account exhibiting suspicious behavior and the AWS API endpoints and the Internet. This will result in impaired service to and from the account in question, so it is in both the customers' and AWS' best interests that prompt contact can be established. This is best achieved by setting AWS account contact details to point to resources which have multiple individuals as recipients, such as email aliases and PABX hunt groups.

**External Reference:** CIS Amazon Web Services Foundations Benchmark v7.0.0, Section 2.2

**Evidence**

Perform the following with a user who has permission to read and write Billing information (aws-portal:*Billing )

**From Console:**

1. Sign in to the AWS Management Console and open the `Billing and Cost Management` console at [https://console.aws.amazon.com/billing/home#/](https://console.aws.amazon.com/billing/home#/).
2. On the navigation bar, choose your account name, and then choose `Account`.
3. On the `Account Settings` page, review and verify the current details.
4. Under `Contact Information`, review and verify the current details.

**From Command Line:**



1. Run the following command:


```
aws account get-contact-information

```

**Verification**

Evidence or test output indicates that the tenant is configured with contact information and the developer affirms that this contact information is current.

---

### 2.3.2 Ensure security contact information is registered
**Platform:** AWS

**Rationale:** Specifying security-specific contact information will help ensure that security advisories sent by AWS reach the team in your organization that is best equipped to respond to them.

**External Reference:** CIS Amazon Web Services Foundations Benchmark v7.0.0, Section 2.3

**Evidence**

Perform the following to determine if security contact information is present:

**From Console:**



1. Click on your account name at the top right corner of the console
2. From the drop-down menu Click `My Account`
3. Scroll down to the `Alternate Contacts` section
4. Ensure contact information is specified in the `Security` section

**From Command Line:**



1. Run the following command:


```
aws account get-alternate-contact --alternate-contact-type SECURITY

```



2. Ensure proper contact information is specified for the `Security` contact.

**Verification**

Evidence or test output indicates that the tenant is configured with security contact information and the developer affirms that this contact information is current.

## 2.7 Configure Data Access Control Lists

### Description

Configure data access control lists based on a user’s need to know. Apply data access control lists, also known as access permissions, to local and remote file systems, databases, and applications.


### Rationale

The principle of least privilege reduces the risk of unauthorized actions being taken in your systems.


### Audit

---

### 2.7.1 Ensure no 'root' user account access key exists
**Platform:** AWS

**Rationale:** Deleting access keys associated with the 'root' user account limits vectors by which the account can be compromised. Additionally, deleting the 'root' access keys encourages the creation and use of role based accounts that are least privileged.

**External Reference:** CIS Amazon Web Services Foundations Benchmark v7.0.0, Section 2.4

**Evidence**

Perform the following to determine if the 'root' user account has access keys:

**From Console:**

1. Login to the AWS Management Console.
2. Click `Services`.
3. Click `IAM`.
4. Click on `Credential Report`.
5. This will download a `.csv` file which contains credential usage for all IAM users within an AWS Account - open this file.
6. For the `<root_account>` user, ensure the `access_key_1_active` and `access_key_2_active` fields are set to `FALSE`.

**From Command Line:**

Run the following command:


```
aws iam get-account-summary | grep "AccountAccessKeysPresent"
```


If no 'root' access keys exist the output will show `"AccountAccessKeysPresent": 0,`.

If the output shows a "1", then 'root' keys exist and should be deleted.

**Verification**

Evidence or test output indicates that no root user account access key exists.

---

### 2.7.2 REMOVED — Retired in CIS v7.0.0

**Status:** Removed — This requirement (Do not setup access keys during initial user setup) was retired in CIS AWS Foundations Benchmark v7.0.0 (previously CIS v2.0.0 Section 1.11).

---

### 2.7.3 Ensure IAM policies that allow full "\*:\*" administrative privileges are not attached
**Platform:** AWS

**Rationale:** It's more secure to start with a minimum set of permissions and grant additional permissions as necessary, rather than starting with permissions that are too lenient and then trying to tighten them later.

Providing full administrative privileges instead of restricting to the minimum set of permissions that the user is required to do exposes the resources to potentially unwanted actions.

IAM policies that have a statement with "Effect": "Allow" with "Action": "\*" over "Resource": "\*" should be removed.

**External Reference:** CIS Amazon Web Services Foundations Benchmark v7.0.0, Section 2.14, [AWS Security Hub IAM.1](https://docs.aws.amazon.com/securityhub/latest/userguide/iam-controls.html#iam-1)

**Evidence**

Perform the following to determine what policies are created:

**From Command Line:**



1. Run the following to get a list of IAM policies:


```
 aws iam list-policies --only-attached --output text

```



2. For each policy returned, run the following command to determine if any policies is allowing full administrative privileges on the account:


```
 aws iam get-policy-version --policy-arn <policy_arn> --version-id <version>

```



3. In output ensure policy should not have any Statement block with `"Effect": "Allow"` and `Action` set to `"*"` and `Resource` set to `"*"`

**Verification**

Evidence or test output indicates that no customer-managed IAM policy that allows full administrative privileges are attached (i.e., in effect within the AWS account). Note that inline and AWS-managed policies are exempt from this requirement.

---

### 2.7.7 Ensure access to AWSCloudShellFullAccess is restricted
**Platform:** AWS

**Rationale:** AWS CloudShell provides browser-based shell access to AWS resources. The AWSCloudShellFullAccess managed policy grants full CloudShell permissions including file upload/download capabilities, which could be used for data exfiltration if not properly restricted. Access should be limited to users who specifically require it.

**External Reference:** CIS Amazon Web Services Foundations Benchmark v7.0.0, Section 2.20

**Evidence**

**From Console:**

1. Sign in to the AWS Management Console and open the IAM console at `https://console.aws.amazon.com/iam`
2. In the left navigation panel, select `Policies`
3. Search for `AWSCloudShellFullAccess`
4. Select the policy and navigate to the `Entities attached` tab
5. Review the list of users, groups, and roles that have this policy attached
6. Verify that only authorized entities have this broad access

**From Command Line:**

1. Run the following command to list entities with the AWSCloudShellFullAccess policy:

```
aws iam list-entities-for-policy --policy-arn arn:aws:iam::aws:policy/AWSCloudShellFullAccess
```

2. Review the output and verify that only authorized users, groups, and roles have the policy attached.

**Verification**

Evidence or test output indicates that access to AWSCloudShellFullAccess is restricted to only authorized entities. Manual review is required to determine if the level of access is appropriate.

---

### 2.7.8 Ensure AWS resource policies do not allow unrestricted access using "Principal": "*"
**Platform:** AWS

**Rationale:** Resource-based policies on S3 buckets, SQS queues, SNS topics, and Lambda functions that specify `"Principal": "*"` with `"Effect": "Allow"` without restrictive conditions grant access to any AWS principal in any account. This significantly increases the risk of unauthorized data access, resource abuse, or data exfiltration.

**External Reference:** CIS Amazon Web Services Foundations Benchmark v7.0.0, Section 2.21

**Evidence**

**From Command Line:**

1. Identify resources that support resource-based policies (S3 buckets, SQS queues, SNS topics, Lambda functions)

2. Retrieve and review policies for each resource type:

S3 Bucket Policies:
```
aws s3api get-bucket-policy --bucket <bucket_name>
```

SQS Queue Policies:
```
aws sqs get-queue-attributes --queue-url <queue_url> --attribute-names Policy
```

SNS Topic Policies:
```
aws sns get-topic-attributes --topic-arn <topic_arn>
```

Lambda Resource Policies:
```
aws lambda get-policy --function-name <function_name>
```

3. For each policy, check for statements with `"Effect": "Allow"` and `"Principal": "*"` or `{"AWS": "*"}`. If found, verify that restrictive conditions (such as `aws:PrincipalOrgID`, `aws:SourceVpc`, `aws:SourceAccount`, etc.) limit access to trusted identities.

**Verification**

Evidence or test output indicates that no resource policies allow unrestricted access via `"Principal": "*"` without appropriate conditions. Manual review is required to evaluate condition adequacy.

## 2.8 Establish and Maintain a Secure Configuration Process

### **Description**

Establish and maintain a secure configuration process for enterprise assets (end-user devices, including portable and mobile, non-computing/IoT devices, and servers) and software (operating systems and applications). Review and update documentation annually, or when significant enterprise changes occur that could impact this Safeguard.


### **Rationale**

"""This CIS Control provides guidance for securing hardware and software. As delivered by the CSP, the default configurations for operating systems and applications are normally geared toward ease-of-deployment and ease-of-use -- not security. Basic controls, open services and ports, default accounts or passwords, older (vulnerable) protocols, pre-installation of unneeded software -- all can be exploitable in their default state. Even if a strong initial configuration is developed and deployed in the cloud, it must be continually managed to avoid configuration drift as software is updated or patched, new security vulnerabilities are reported, and configurations are “tweaked” to allow the installation of new software or to support new operational requirements. If not, attackers will find opportunities to exploit both network- accessible services and client software."""


### **Audit**

---

### 2.8.2 Ensure IAM password policy requires minimum length of 14 or greater
**Platform:** AWS

**Rationale:** Setting a password complexity policy increases account resiliency against brute force login attempts.

**External Reference:** CIS Amazon Web Services Foundations Benchmark v7.0.0, Section 2.8

**Evidence**

Perform the following to ensure the password policy is configured as prescribed:

**From Console:**



1. Login to AWS Console (with appropriate permissions to View Identity Access Management Account Settings)
2. Go to IAM Service on the AWS Console
3. Click on Account Settings on the Left Pane
4. Ensure "Minimum password length" is set to 14 or greater.

**From Command Line:**


```
aws iam get-account-password-policy
```


Ensure the output of the above command includes "MinimumPasswordLength": 14 (or higher)

**Verification**

Evidence or test output indicates that the IAM password policy requires a minimum length of 14 or greater.

---

### 2.8.3 REMOVED — Retired in CIS v7.0.0

**Status:** Removed — This requirement (Ensure there is only one active access key available for any single IAM user) was retired in CIS AWS Foundations Benchmark v7.0.0 (previously CIS v2.0.0 Section 1.13).

---

### 2.8.4 Ensure access keys are rotated every 90 days or less
**Platform:** AWS

**Rationale:** Rotating access keys will reduce the window of opportunity for an access key that is associated with a compromised or terminated account to be used.

Access keys should be rotated to ensure that data cannot be accessed with an old key which might have been lost, cracked, or stolen.

**External Reference:** CIS Amazon Web Services Foundations Benchmark v7.0.0, Section 2.12

**Evidence**

Perform the following to determine if access keys are rotated as prescribed:

**From Console:**

1. Go to Management Console ([https://console.aws.amazon.com/iam](https://console.aws.amazon.com/iam))
2. Click on `Users`
3. Click `setting` icon
4. Ensure \"Active key age\" is enabled within \"Visible Columns\"
5. Close the preferences pane
6. Ensure that the Active key age column for every user is either "-" (indicating that there is no active access key) or a value of 90 days or less.

**From Command Line:**

1. Generate and retrieve an IAM credential report using the following commands:

```
aws iam generate-credential-report
aws iam get-credential-report --query 'Content' --output text | base64 -d
```

2. For each row in the report, check if `access_key_1_active` is `true`. If so, verify that `access_key_1_last_rotated` (a date in ISO 8601 date-time format) lies within the last 90 days.
3. For each row in the report, check if `access_key_2_active` is `true`. If so, verify that `access_key_2_last_rotated` lies within the last 90 days.

**Verification**

Evidence or test output indicates that no user has an active access key with the last rotated date greater than 90 days in the past.

---

### 2.8.5 Ensure that all expired SSL/TLS certificates stored in AWS IAM are removed
**Platform:** AWS

**Rationale:** Removing expired SSL/TLS certificates eliminates the risk that an invalid certificate will be deployed accidentally to a resource such as AWS Elastic Load Balancer (ELB), which can damage the credibility of the application or website behind the ELB. As a best practice, it is recommended to delete expired certificates and migrate certificate management to AWS Certificate Manager (ACM) where supported.

**External Reference:** CIS Amazon Web Services Foundations Benchmark v7.0.0, Section 2.17

**Evidence**

**From Command Line:**

1. Run the following command to list all IAM-stored server certificates:

```
aws iam list-server-certificates
```

2. Examine the `Expiration` field for each certificate returned. If any certificate has an `Expiration` date in the past, it should be removed.

3. To delete an expired certificate:

```
aws iam delete-server-certificate --server-certificate-name <certificate_name>
```

**Verification**

Evidence or test output indicates that no expired SSL/TLS certificates are stored in AWS IAM.

## 2.9 Use Unique Passwords

### Description

Use unique passwords for all enterprise assets. Best practice implementation includes, at a minimum, an 8-character password for accounts using MFA and a 14-character password for accounts not using MFA.


### Rationale

Malicious users automate login attempts using username and password databases from breaches of other systems. Password policies can help to reduce the risk of a breached or otherwise insecure password being used.


### Audit

---

### 2.9.1 Ensure IAM password policy prevents password reuse
**Platform:** AWS

**Rationale:** Preventing password reuse increases account resiliency against brute force login attempts.

**External Reference:** CIS Amazon Web Services Foundations Benchmark v7.0.0, Section 2.9

**Evidence**

Perform the following to ensure the password policy is configured as prescribed:

**From Console:**

1. Login to AWS Console (with appropriate permissions to View Identity Access Management Account Settings)
2. Go to IAM Service on the AWS Console
3. Click on Account Settings on the Left Pane
4. Ensure "Prevent password reuse" is checked
5. Ensure "Number of passwords to remember" is set to 24

**From Command Line:**


```
aws iam get-account-password-policy
```


Ensure the output of the above command includes "PasswordReusePrevention": 24

**Verification**

Evidence or test output indicates that the IAM password policy prevents password reuse.

## 2.10 Disable Dormant Accounts

### Description

Delete or disable any dormant accounts after a period of 45 days of inactivity, where supported.


### Rationale

Ensuring that dormant accounts are disabled when they're no longer needed reduces the target area for malicious users.


### Audit

---

### 2.10.1 Ensure credentials unused for 45 days or greater are disabled
**Platform:** AWS

**Rationale:** Disabling or removing unnecessary credentials will reduce the window of opportunity for credentials associated with a compromised or abandoned account to be used.

**External Reference:** CIS Amazon Web Services Foundations Benchmark v7.0.0, Section 2.11

**Evidence**

Perform the following to determine if unused credentials exist:

**From Console:**


1. Login to the AWS Management Console
2. Click `Services`
3. Click `IAM`
4. Click on `Users`
5. Click the `Settings` (gear) icon.
6. Select `Console last sign-in`, `Access key last used`, and `Access Key Id`
7. Click on `Close`
8. Check and ensure that the `Console last sign-in` is less than 45 days ago.

**Note** - `Never` means the user has never logged in.



1. Check and ensure that `Access key age` is less than 45 days and that `Access key last used` does not say `None`

If the user hasn't signed into the Console in the last 45 days or Access keys are over 45 days old then refer to the remediation in the CIS Benchmark.

**From Command Line:**

**Download Credential Report:**



1. Run the following commands:


```
 aws iam generate-credential-report

 aws iam get-credential-report --query 'Content' --output text | base64 -d | cut -d, -f1,4,5,6,9,10,11,14,15,16 | grep -v '^<root_account>'
```


**Ensure unused credentials do not exist:**



1. For each user having `password_enabled` set to `TRUE` , ensure `password_last_used_date` is less than `45` days ago.
* When `password_enabled` is set to `TRUE` and `password_last_used` is set to `No_Information` , ensure `password_last_changed` is less than 45 days ago.
1. For each user having an `access_key_1_active` or `access_key_2_active` to `TRUE` , ensure the corresponding `access_key_n_last_used_date` is less than `45` days ago.
* When a user having an `access_key_x_active` (where x is 1 or 2) to `TRUE` and corresponding access_key_x_last_used_date is set to `N/A', ensure `access_key_x_last_rotated` is less than 45 days ago.

**Verification**

Evidence or test output indicates that no dormant credentials exist as defined by login via password greater than 45 days in the past or last access key active date greater than 45 days in the past.

## 2.11 Restrict Administrator Privileges to Dedicated Administrator Accounts

### Description

Restrict administrator privileges to dedicated administrator accounts on enterprise assets. Conduct general computing activities, such as internet browsing, email, and productivity suite use, from the user’s primary, non-privileged account.


### Rationale

As a matter of good practice, users who can take administrative actions should use regular permissions for routine actions that do not require administrative privileges. This reduces the damage that could occur if the user encounters a malicious exploit attempt.


### Audit

---

### 2.11.1 Eliminate use of the 'root' user for administrative and daily tasks
**Platform:** AWS

**Rationale:** The 'root user' has unrestricted access to and control over all account resources. Use of it is inconsistent with the principles of least privilege and separation of duties, and can lead to unnecessary harm due to error or account compromise.

**External Reference:** CIS Amazon Web Services Foundations Benchmark v7.0.0, Section 2.7

**Evidence**

**From Console:**



1. Login to the AWS Management Console at `https://console.aws.amazon.com/iam/`
2. In the left pane, click `Credential Report`
3. Click on `Download Report`
4. Open of Save the file locally
5. Locate the `<root account>` under the user column
6. Review `password_last_used, access_key_1_last_used_date, access_key_2_last_used_date` to determine when the 'root user' was last used.

**From Command Line:**

Run the following CLI commands to provide a credential report for determining the last time the 'root user' was used:


```
aws iam generate-credential-report

aws iam get-credential-report --query 'Content' --output text | base64 -d | cut -d, -f1,5,11,16 | grep -B1 '<root_account>'
```


Review `password_last_used`, `access_key_1_last_used_date`, `access_key_2_last_used_date` to determine when the _root user_ was last used.

**Note:** There are a few conditions under which the use of the 'root' user account is required. Please see the reference links for all of the tasks that require use of the 'root' user.

**Verification**

Evidence or test output indicates the root account is not being used for any purpose except when absolutely necessary.

## 2.14 Require MFA for Externally-Exposed Applications

### Description

Require all externally-exposed enterprise or third-party applications to enforce MFA, where supported. Enforcing MFA through a directory service or SSO provider is a satisfactory implementation of this Safeguard.


### Rationale

Requiring MFA makes it harder for malicious attackers to takeover accounts, e.g., by re-using username and password combinations that have become leaked from other systems


### Audit

---

### 2.14.9 Ensure MFA is enabled for all IAM users that have a console password
**Platform:** AWS

**Rationale:** Multi-Factor Authentication (MFA) adds an extra layer of authentication assurance beyond traditional credentials. With MFA enabled, when a user signs in to the AWS Console, they are prompted for their username and password as well as an authentication code from their physical or virtual MFA device. It is recommended that MFA be enabled for all IAM users that have a console password.

**External Reference:** CIS Amazon Web Services Foundations Benchmark v7.0.0, Section 2.10

**Evidence**

**From Console:**

1. Sign in to the AWS Management Console and open the IAM console at `https://console.aws.amazon.com/iam`
2. In the left pane, select `Users`
3. If the `MFA` or `Password age` columns are not visible, click the gear icon in the upper right corner and enable them
4. Ensure that for each user where the `Password age` column shows a value, the `MFA` column shows `Virtual`, `U2F Security Key`, or `Hardware`

**From Command Line:**

1. Generate and download the IAM credential report:

```
aws iam generate-credential-report
aws iam get-credential-report --query 'Content' --output text | base64 -d
```

2. For each user where `password_enabled` is `true`, verify that `mfa_active` is also `true`.

**Verification**

Evidence or test output indicates that MFA is enabled for all IAM users that have a console password.

## 2.16 Require MFA for Administrative Access

### Description

Require MFA for all administrative access accounts, where supported, on all enterprise assets, whether managed on-site or through a third-party provider.


### Rationale

Requiring MFA makes it harder for malicious attackers to takeover accounts, e.g., by re-using username and password combinations that have become leaked from other systems


### Audit

---

### 2.16.1 Ensure MFA is enabled for the 'root' user account
**Platform:** AWS

**Rationale:** Enabling MFA provides increased security for console access as it requires the authenticating principal to possess a device that emits a time-sensitive key and have knowledge of a credential.

**External Reference:** CIS Amazon Web Services Foundations Benchmark v7.0.0, Section 2.5

**Evidence**

Perform the following to determine if the 'root' user account has MFA setup:

**From Console:**



1. Login to the AWS Management Console
2. Click `Services`
3. Click `IAM`
4. Click on `Credential Report`
5. This will download a `.csv` file which contains credential usage for all IAM users within an AWS Account - open this file
6. For the `<root_account>` user, ensure the `mfa_active` field is set to `TRUE` .

**From Command Line:**



1. Run the following command:


```
 aws iam get-account-summary | grep "AccountMFAEnabled"

```



2. Ensure the AccountMFAEnabled property is set to 1

**Verification**

Evidence or test output indicates that MFA is enabled for root user access.

## 2.18 Define and Maintain Role-Based Access Control

### Description

Define and maintain role-based access control, through determining and documenting the access rights necessary for each role within the enterprise to successfully carry out its assigned duties. Perform access control reviews of enterprise assets to validate that all privileges are authorized, on a recurring schedule at a minimum annually, or more frequently.


### Rationale

Standardizing the mechanism for granting cloud permissions reduces the risk of an unintentional or unnoticed privilege.


### Audit

---

### 2.18.1 Ensure IAM Users Receive Permissions Only Through Groups
**Platform:** AWS

**Rationale:** Assigning IAM policy only through groups unifies permissions management to a single, flexible layer consistent with organizational functional roles. By unifying permissions management, the likelihood of excessive permissions is reduced.

**External Reference:** CIS Amazon Web Services Foundations Benchmark v7.0.0, Section 2.13

**Evidence**

Perform the following to determine if an inline policy is set or a policy is directly attached to users:



1. Run the following to get a list of IAM users:


```
 aws iam list-users --query 'Users[*].UserName' --output text

```



2. For each user returned, run the following command to determine if any policies are attached to them:


```
 aws iam list-attached-user-policies --user-name <iam_user>
 aws iam list-user-policies --user-name <iam_user>

```



3. If any policies are returned, the user has an inline policy or direct policy attachment.

**Verification**

Evidence or test output indicates that IAM users receive permissions only through groups.

# 3 Logging and Monitoring
## 3.4 Log Confidential Data Access

### Description

Log confidential data access, including modification and disposal.


### Rationale

Organizations need reliable forensic information about access, modification, and deletion of confidential data.


### Audit

---

### 3.4.1 Ensure S3 bucket access logging is enabled on the CloudTrail S3 bucket
**Platform:** AWS

**Rationale:** By enabling S3 bucket logging on target S3 buckets, it is possible to capture all events which may affect objects within any target buckets. Configuring logs to be placed in a separate bucket allows access to log information which can be useful in security and incident response workflows.

**External Reference:** CIS Amazon Web Services Foundations Benchmark v7.0.0, Section 4.4

**Evidence**

Perform the following ensure the CloudTrail S3 bucket has access logging is enabled:

**From Console:**



1. Go to the Amazon CloudTrail console at [https://console.aws.amazon.com/cloudtrail/home](https://console.aws.amazon.com/cloudtrail/home)
2. In the navigation pane on the left, click Trails.
3. In the Trails pane, note the bucket names in the S3 bucket column.
4. Go to the Amazon S3 console at [https://console.aws.amazon.com/s3](https://console.aws.amazon.com/s3).
5. For each bucket noted in step 3, click on a target S3 Bucket.
6. Click on `Properties`
7. In the `Server access logging` section, verify that server access logging is `Enabled`
8. Repeat the above steps for each in-use region

**From Command Line:**



1. Get the name of the S3 bucket that CloudTrail is logging to:


```
aws cloudtrail describe-trails --query 'trailList[*].S3BucketName'

```



2. Ensure Bucket Logging is enabled:


```
aws s3api get-bucket-logging --bucket <s3_bucket_for_cloudtrail>
```


Ensure command does not return empty output.

Sample Output for a bucket with logging enabled:


```
{
 "LoggingEnabled": {
 "TargetPrefix": "<Prefix_Test>",
 "TargetBucket": "<Bucket_name_for_Storing_Logs>"
 }
}
```

3. Repeat the above steps for each in-use region.


**Verification**

Evidence or test output indicates that all S3 buckets containing confidential data have access logging enabled with a CloudTrail destination.

## 3.5 Configure Data Access Control Lists

### Description

Configure data access control lists based on a user’s need to know. Apply data access control lists, also known as access permissions, to local and remote file systems, databases, and applications.


### Rationale

The principle of least privilege reduces the risk of unauthorized actions being taken in your systems.


### Audit

---

### 3.5.1 REMOVED — Retired in CIS v7.0.0

**Status:** Removed — This requirement (Ensure the S3 bucket used to store CloudTrail logs is not publicly accessible) was retired in CIS AWS Foundations Benchmark v7.0.0 (previously CIS v2.0.0 Section 3.3). S3 now blocks public access by default; covered by existing check 5.5.1 (S3 Block Public Access).

## 3.8 Perform Automated Vulnerability Scans of Internal Enterprise Assets

### Description

Perform automated vulnerability scans of internal enterprise assets on a quarterly, or more frequent, basis. Conduct both authenticated and unauthenticated scans, using a SCAP-compliant vulnerability scanning tool.


### Rationale

Tools can help to identify vulnerabilities that require remediation.


### Audit

---

### 3.8.2 Ensure that IAM External Access Analyzer is enabled for all regions
**Platform:** AWS

**Rationale:** IAM Access Analyzer continuously monitors resource policies to identify resources shared with external entities. Enabling it in all regions ensures comprehensive detection of unintended access across the entire AWS account.

**External Reference:** CIS Amazon Web Services Foundations Benchmark v7.0.0, Section 2.18

**Evidence**

**From Console:**

1. Sign in to the AWS Management Console
2. Open the IAM console at `https://console.aws.amazon.com/iam/`
3. In the left navigation panel, select `Access Analyzer`
4. Ensure that at least one analyzer with type `ACCOUNT` exists and is `ACTIVE`
5. Repeat for each region

**From Command Line:**

1. Run the following command in each region:

```
aws accessanalyzer list-analyzers --region <region> --query 'analyzers[?type==`ACCOUNT`].{name:name,status:status}'
```

2. Verify that at least one ACCOUNT-level analyzer exists and has status `ACTIVE` in each enabled region.

**Verification**

Evidence or test output indicates that IAM External Access Analyzer is enabled in all regions.

## 3.9 Conduct Audit Log Reviews

### Description

Conduct reviews of audit logs to detect anomalies or abnormal events that could indicate a potential threat. Conduct reviews on a weekly, or more frequent, basis.


### Rationale

Logs may contain indications of compromise, so it's important to review logs regularly to detect and stop unauthorized or destructive actions from taking place in your systems.


### Audit

---

### 3.9.1 Ensure management console sign-in without MFA is monitored
**Platform:** AWS

**Rationale:** CloudWatch is an AWS native service that allows you to observe and monitor resources and applications. CloudTrail Logs can also be sent to an external Security information and event management (SIEM) environment for monitoring and alerting.

Monitoring for single-factor console logins will increase visibility into accounts that are not protected by MFA. These types of accounts are more susceptible to compromise and unauthorized access.

**External Reference:** CIS Amazon Web Services Foundations Benchmark v7.0.0, Section 5.2

**Evidence**

If you are using CloudTrails and CloudWatch, perform the following to ensure that there is at least one active multi-region CloudTrail with prescribed metric filters and alarms configured:



1. Identify the log group name configured for use with active multi-region CloudTrail:
   * List all `CloudTrails`:


   ```
   aws cloudtrail describe-trails

   ```



   * ` \
   `Identify Multi region Cloudtrails: `Trails with "IsMultiRegionTrail" set to true`
   * From value associated with CloudWatchLogsLogGroupArn note `<cloudtrail_log_group_name>`

   Example: for CloudWatchLogsLogGroupArn that looks like `arn:aws:logs:<region>:<aws_account_number>:log-group:NewGroup:*`, `<cloudtrail_log_group_name>` would be `NewGroup`



   * Ensure Identified Multi region `CloudTrail` is active


   ```
   aws cloudtrail get-trail-status --name <Name of a Multi-region CloudTrail>
   ```


   Ensure in the output that `IsLogging` is set to `TRUE`



   * Ensure identified Multi-region 'Cloudtrail' captures all Management Events


   ```
   aws cloudtrail get-event-selectors --trail-name <trailname shown in describe-trails>
   ```


   Ensure in the output there is at least one Event Selector for a Trail with `IncludeManagementEvents` set to `true` and `ReadWriteType` set to `All`



2. Get a list of all associated metric filters for this `<cloudtrail_log_group_name>`:


   ```
   aws logs describe-metric-filters --log-group-name "<cloudtrail_log_group_name>"

   ```



3. Ensure the output from the above command contains the following:


   ```
   "filterPattern": "{ ($.eventName = "ConsoleLogin") && ($.additionalEventData.MFAUsed != "Yes") }"
   ```


   Or (To reduce false positives incase Single Sign-On (SSO) is used in organization):


   ```
   "filterPattern": "{ ($.eventName = "ConsoleLogin") && ($.additionalEventData.MFAUsed != "Yes") && ($.userIdentity.type = "IAMUser") && ($.responseElements.ConsoleLogin = "Success") }"

   ```



4. ` \
`Note the `<no_mfa_console_signin_metric>` value associated with the `filterPattern` found in step 3.
5. Get a list of CloudWatch alarms and filter on the `<no_mfa_console_signin_metric>` captured in step 4.


   ```
   aws cloudwatch describe-alarms --query 'MetricAlarms[?MetricName== `<no_mfa_console_signin_metric>`]'

   ```



6. ` \
`Note the `AlarmActions` value - this will provide the SNS topic ARN value.
7. Ensure there is at least one active subscriber to the SNS topic


```
aws sns list-subscriptions-by-topic --topic-arn <sns_topic_arn>
```


at least one subscription should have "SubscriptionArn" with valid aws ARN.


```
Example of valid "SubscriptionArn": "arn:aws:sns:<region>:<aws_account_number>:<SnsTopicName>:<SubscriptionID>"
```


**Verification**

Evidence or test output indicates that there is at least one active multi-region CloudTrail with prescribed metric filters and alarms configured related to console sign in without MFA.

---

### 3.9.2 Ensure usage of 'root' account is monitored
**Platform:** AWS

**Rationale:** Monitoring for 'root' account logins will provide visibility into the use of a fully privileged account and an opportunity to reduce the use of it.

Cloud Watch is an AWS native service that allows you to observe and monitor resources and applications. CloudTrail Logs can also be sent to an external Security information and event management (SIEM) environment for monitoring and alerting.

**External Reference:** CIS Amazon Web Services Foundations Benchmark v7.0.0, Section 5.3

**Evidence**

If you are using CloudTrails and CloudWatch, perform the following to ensure that there is at least one active multi-region CloudTrail with prescribed metric filters and alarms configured:



1. Identify the log group name configured for use with active multi-region CloudTrail:
   * List all CloudTrails:


   ```
   aws cloudtrail describe-trails

   ```



   * Identify Multi region Cloudtrails: `Trails with "IsMultiRegionTrail" set to true`
   * From value associated with CloudWatchLogsLogGroupArn note `<cloudtrail_log_group_name>`

   Example: for CloudWatchLogsLogGroupArn that looks like `arn:aws:logs:<region>:<aws_account_number>:log-group:NewGroup:*`, `<cloudtrail_log_group_name>` would be `NewGroup`



   * Ensure Identified Multi region CloudTrail is active


   ```
   aws cloudtrail get-trail-status --name <Name of a Multi-region CloudTrail>
   ```


   ensure `IsLogging` is set to `TRUE`



   * Ensure identified Multi-region Cloudtrail captures all Management Events


   ```
   aws cloudtrail get-event-selectors --trail-name <trailname shown in describe-trails>
   ```


   Ensure there is at least one Event Selector for a Trail with `IncludeManagementEvents` set to `true` and `ReadWriteType` set to `All`



2. Get a list of all associated metric filters for this `<cloudtrail_log_group_name>`:


   ```
   aws logs describe-metric-filters --log-group-name "<cloudtrail_log_group_name>"

   ```



3. Ensure the output from the above command contains the following:


   ```
   "filterPattern": "{ $.userIdentity.type = "Root" && $.userIdentity.invokedBy NOT EXISTS && $.eventType != "AwsServiceEvent" }"

   ```



4. ` \
`Note the `<root_usage_metric>` value associated with the `filterPattern` found in step 3.
5. Get a list of CloudWatch alarms and filter on the `<root_usage_metric>` captured in step 4.


   ```
   aws cloudwatch describe-alarms --query 'MetricAlarms[?MetricName== `<root_usage_metric>`]'

   ```



6. ` \
`Note the `AlarmActions` value - this will provide the SNS topic ARN value.
7. Ensure there is at least one active subscriber to the SNS topic


   ```
   aws sns list-subscriptions-by-topic --topic-arn <sns_topic_arn>
   ```


   at least one subscription should have "SubscriptionArn" with valid aws ARN.


   ```
   Example of valid "SubscriptionArn": "arn:aws:sns:<region>:<aws_account_number>:<SnsTopicName>:<SubscriptionID>"
   ```


**Verification**

Evidence or test output indicates that there is at least one active multi-region CloudTrail with prescribed metric filters and alarms configured related to use of the root account.

---

### 3.9.3 Ensure IAM policy changes are monitored
**Platform:** AWS

**Rationale:** CloudWatch is an AWS native service that allows you to observe and monitor resources and applications. CloudTrail Logs can also be sent to an external Security information and event management (SIEM) environment for monitoring and alerting.

Monitoring changes to IAM policies will help ensure authentication and authorization controls remain intact.

**External Reference:** CIS Amazon Web Services Foundations Benchmark v7.0.0, Section 5.4

**Evidence**

If you are using CloudTrails and CloudWatch, perform the following to ensure that there is at least one active multi-region CloudTrail with prescribed metric filters and alarms configured:



1. Identify the log group name configured for use with active multi-region CloudTrail:
   * List all CloudTrails:


   ```
   aws cloudtrail describe-trails

   ```



   * Identify Multi region Cloudtrails: `Trails with "IsMultiRegionTrail" set to true`
   * From value associated with CloudWatchLogsLogGroupArn note `<cloudtrail_log_group_name>`

   Example: for CloudWatchLogsLogGroupArn that looks like `arn:aws:logs:<region>:<aws_account_number>:log-group:NewGroup:*`, `<cloudtrail_log_group_name>` would be `NewGroup`



   * Ensure Identified Multi region CloudTrail is active


   ```
   aws cloudtrail get-trail-status --name <Name of a Multi-region CloudTrail>
   ```


   ensure `IsLogging` is set to `TRUE`



   * Ensure identified Multi-region Cloudtrail captures all Management Events


   ```
   aws cloudtrail get-event-selectors --trail-name <trailname shown in describe-trails>
   ```


   Ensure there is at least one Event Selector for a Trail with `IncludeManagementEvents` set to `true` and `ReadWriteType` set to `All`



2. Get a list of all associated metric filters for this `<cloudtrail_log_group_name>`:


   ```
   aws logs describe-metric-filters --log-group-name "<cloudtrail_log_group_name>"

   ```



3. Ensure the output from the above command contains the following:


   ```
   "filterPattern": "{($.eventName=DeleteGroupPolicy)||($.eventName=DeleteRolePolicy)||($.eventName=DeleteUserPolicy)||($.eventName=PutGroupPolicy)||($.eventName=PutRolePolicy)||($.eventName=PutUserPolicy)||($.eventName=CreatePolicy)||($.eventName=DeletePolicy)||($.eventName=CreatePolicyVersion)||($.eventName=DeletePolicyVersion)||($.eventName=AttachRolePolicy)||($.eventName=DetachRolePolicy)||($.eventName=AttachUserPolicy)||($.eventName=DetachUserPolicy)||($.eventName=AttachGroupPolicy)||($.eventName=DetachGroupPolicy)}"

   ```



4. ` \
`Note the `<iam_changes_metric>` value associated with the `filterPattern` found in step 3.
5. Get a list of CloudWatch alarms and filter on the `<iam_changes_metric>` captured in step 4.


   ```
   aws cloudwatch describe-alarms --query 'MetricAlarms[?MetricName== `<iam_changes_metric>`]'

   ```



6. ` \
`Note the `AlarmActions` value - this will provide the SNS topic ARN value.
7. Ensure there is at least one active subscriber to the SNS topic


   ```
   aws sns list-subscriptions-by-topic --topic-arn <sns_topic_arn>
   ```


   at least one subscription should have "SubscriptionArn" with valid aws ARN.


   ```
   Example of valid "SubscriptionArn": "arn:aws:sns:<region>:<aws_account_number>:<SnsTopicName>:<SubscriptionID>"
   ```


**Verification**

Evidence or test output indicates that there is at least one active multi-region CloudTrail with prescribed metric filters and alarms configured related to IAM policy changes.

---

### 3.9.4 Ensure CloudTrail configuration changes are monitored
**Platform:** AWS

**Rationale:** Monitoring changes to CloudTrail's configuration will help ensure sustained visibility to activities performed in the AWS account.

**External Reference:** CIS Amazon Web Services Foundations Benchmark v7.0.0, Section 5.5

**Evidence**

If you are using CloudTrails and CloudWatch, perform the following to ensure that there is at least one active multi-region CloudTrail with prescribed metric filters and alarms configured, or that the filters are configured in the appropriate SIEM alerts:



1. Identify the log group name configured for use with active multi-region CloudTrail:
   * List all CloudTrails: `aws cloudtrail describe-trails`
   * Identify Multi region Cloudtrails: `Trails with "IsMultiRegionTrail" set to true`
   * From value associated with CloudWatchLogsLogGroupArn note `<cloudtrail_log_group_name>`

   Example: for CloudWatchLogsLogGroupArn that looks like `arn:aws:logs:<region>:<aws_account_number>:log-group:NewGroup:*`, `<cloudtrail_log_group_name>` would be `NewGroup`



   * Ensure Identified Multi region CloudTrail is active


   ```
   aws cloudtrail get-trail-status --name <Name of a Multi-region CloudTrail>
   ```


   ensure `IsLogging` is set to `TRUE`



   * Ensure identified Multi-region Cloudtrail captures all Management Events


   ```
   aws cloudtrail get-event-selectors --trail-name <trailname shown in describe-trails>
   ```


   Ensure there is at least one Event Selector for a Trail with `IncludeManagementEvents` set to `true` and `ReadWriteType` set to `All`



2. Get a list of all associated metric filters for this `<cloudtrail_log_group_name>`:


   ```
   aws logs describe-metric-filters --log-group-name "<cloudtrail_log_group_name>"

   ```



3. Ensure the filterPattern output from the above command contains the following:


   ```
   "filterPattern": "{ ($.eventName = CreateTrail) || ($.eventName = UpdateTrail) || ($.eventName = DeleteTrail) || ($.eventName = StartLogging) || ($.eventName = StopLogging) }"

   ```



4. ` \
`Note the `<cloudtrail_cfg_changes_metric>` value associated with the `filterPattern` found in step 3.
5. Get a list of CloudWatch alarms and filter on the `<cloudtrail_cfg_changes_metric>` captured in step 4.


   ```
   aws cloudwatch describe-alarms --query 'MetricAlarms[?MetricName== `<cloudtrail_cfg_changes_metric>`]'

   ```



6. ` \
`Note the `AlarmActions` value - this will provide the SNS topic ARN value.
7. Ensure there is at least one active subscriber to the SNS topic


   ```
   aws sns list-subscriptions-by-topic --topic-arn <sns_topic_arn>
   ```


   at least one subscription should have "SubscriptionArn" with valid aws ARN.


   ```
   Example of valid "SubscriptionArn": "arn:aws:sns:<region>:<aws_account_number>:<SnsTopicName>:<SubscriptionID>"
   ```


**Verification**

Evidence or test output indicates that there is at least one active multi-region CloudTrail with prescribed metric filters and alarms configured related to CloudTrail configuration changes.

---

### 3.9.5 Ensure S3 bucket policy changes are monitored
**Platform:** AWS

**Rationale:** CloudWatch is an AWS native service that allows you to observe and monitor resources and applications. CloudTrail Logs can also be sent to an external Security information and event management (SIEM) environment for monitoring and alerting.

Monitoring changes to S3 bucket policies may reduce time to detect and correct permissive policies on sensitive S3 buckets.

**External Reference:** CIS Amazon Web Services Foundations Benchmark v7.0.0, Section 5.8

**Evidence**

If you are using CloudTrails and CloudWatch, perform the following to ensure that there is at least one active multi-region CloudTrail with prescribed metric filters and alarms configured:



1. Identify the log group name configured for use with active multi-region CloudTrail:
   * List all CloudTrails: `aws cloudtrail describe-trails`
   * Identify Multi region Cloudtrails: `Trails with "IsMultiRegionTrail" set to true`
   * From value associated with CloudWatchLogsLogGroupArn note `<cloudtrail_log_group_name>`

   Example: for CloudWatchLogsLogGroupArn that looks like `arn:aws:logs:<region>:<aws_account_number>:log-group:NewGroup:*`, `<cloudtrail_log_group_name>` would be `NewGroup`



   * Ensure Identified Multi region CloudTrail is active


   ```
   aws cloudtrail get-trail-status --name <Name of a Multi-region CloudTrail>
   ```


   ensure `IsLogging` is set to `TRUE`



   * Ensure identified Multi-region Cloudtrail captures all Management Events


   ```
   aws cloudtrail get-event-selectors --trail-name <trailname shown in describe-trails>
   ```


   Ensure there is at least one Event Selector for a Trail with `IncludeManagementEvents` set to `true` and `ReadWriteType` set to `All`



2. Get a list of all associated metric filters for this `<cloudtrail_log_group_name>`:


   ```
   aws logs describe-metric-filters --log-group-name "<cloudtrail_log_group_name>"

   ```



3. Ensure the output from the above command contains the following:


   ```
   "filterPattern": "{ ($.eventSource = s3.amazonaws.com) && (($.eventName = PutBucketAcl) || ($.eventName = PutBucketPolicy) || ($.eventName = PutBucketCors) || ($.eventName = PutBucketLifecycle) || ($.eventName = PutBucketReplication) || ($.eventName = DeleteBucketPolicy) || ($.eventName = DeleteBucketCors) || ($.eventName = DeleteBucketLifecycle) || ($.eventName = DeleteBucketReplication)) }"

   ```



4. ` \
`Note the `<s3_bucket_policy_changes_metric>` value associated with the `filterPattern` found in step 3.
5. Get a list of CloudWatch alarms and filter on the `<s3_bucket_policy_changes_metric>` captured in step 4.


   ```
   aws cloudwatch describe-alarms --query 'MetricAlarms[?MetricName== `<s3_bucket_policy_changes_metric>`]'

   ```



6. ` \
`Note the `AlarmActions` value - this will provide the SNS topic ARN value.
7. Ensure there is at least one active subscriber to the SNS topic


   ```
   aws sns list-subscriptions-by-topic --topic-arn <sns_topic_arn>
   ```


   at least one subscription should have "SubscriptionArn" with valid aws ARN.


   ```
   Example of valid "SubscriptionArn": "arn:aws:sns:<region>:<aws_account_number>:<SnsTopicName>:<SubscriptionID>"
   ```


**Verification**

Evidence or test output indicates that there is at least one active multi-region CloudTrail with prescribed metric filters and alarms configured related to S3 bucket policy changes.

---

### 3.9.6 Ensure changes to network gateways are monitored
**Platform:** AWS

**Rationale:** CloudWatch is an AWS native service that allows you to observe and monitor resources and applications. CloudTrail Logs can also be sent to an external Security information and event management (SIEM) environment for monitoring and alerting.

Monitoring changes to network gateways will help ensure that all ingress/egress traffic traverses the VPC border via a controlled path.

**External Reference:** CIS Amazon Web Services Foundations Benchmark v7.0.0, Section 5.12

**Evidence**

If you are using CloudTrails and CloudWatch, perform the following to ensure that there is at least one active multi-region CloudTrail with prescribed metric filters and alarms configured:



1. Identify the log group name configured for use with active multi-region CloudTrail:
   * List all CloudTrails: `aws cloudtrail describe-trails`
   * Identify Multi region Cloudtrails: `Trails with "IsMultiRegionTrail" set to true`
   * From value associated with CloudWatchLogsLogGroupArn note `<cloudtrail_log_group_name>`

   Example: for CloudWatchLogsLogGroupArn that looks like `arn:aws:logs:<region>:<aws_account_number>:log-group:NewGroup:*`, `<cloudtrail_log_group_name>` would be `NewGroup`



   * Ensure Identified Multi region CloudTrail is active


   ```
   aws cloudtrail get-trail-status --name <Name of a Multi-region CloudTrail>
   ```


   ensure `IsLogging` is set to `TRUE`



   * Ensure identified Multi-region Cloudtrail captures all Management Events


   ```
   aws cloudtrail get-event-selectors --trail-name <trailname shown in describe-trails>
   ```


   Ensure there is at least one Event Selector for a Trail with `IncludeManagementEvents` set to `true` and `ReadWriteType` set to `All`



2. Get a list of all associated metric filters for this `<cloudtrail_log_group_name>`:


   ```
   aws logs describe-metric-filters --log-group-name "<cloudtrail_log_group_name>"

   ```



3. Ensure the output from the above command contains the following:


   ```
   "filterPattern": "{ ($.eventName = CreateCustomerGateway) || ($.eventName = DeleteCustomerGateway) || ($.eventName = AttachInternetGateway) || ($.eventName = CreateInternetGateway) || ($.eventName = DeleteInternetGateway) || ($.eventName = DetachInternetGateway) }"

   ```



4. ` \
`Note the `<network_gw_changes_metric>` value associated with the `filterPattern` found in step 3.
5. Get a list of CloudWatch alarms and filter on the `<network_gw_changes_metric>` captured in step 4.


   ```
   aws cloudwatch describe-alarms --query 'MetricAlarms[?MetricName== `<network_gw_changes_metric>`]'

   ```



6. ` \
`Note the `AlarmActions` value - this will provide the SNS topic ARN value.
7. Ensure there is at least one active subscriber to the SNS topic


   ```
   aws sns list-subscriptions-by-topic --topic-arn <sns_topic_arn>
   ```


   at least one subscription should have "SubscriptionArn" with valid aws ARN.


   ```
   Example of valid "SubscriptionArn": "arn:aws:sns:<region>:<aws_account_number>:<SnsTopicName>:<SubscriptionID>"
   ```


**Verification**

Evidence or test output indicates that there is at least one active multi-region CloudTrail with prescribed metric filters and alarms configured related to Network Gateway changes.

---

### 3.9.7 Ensure route table changes are monitored
**Platform:** AWS

**Rationale:** CloudWatch is an AWS native service that allows you to observe and monitor resources and applications. CloudTrail Logs can also be sent to an external Security information and event management (SIEM) environment for monitoring and alerting.

Monitoring changes to route tables will help ensure that all VPC traffic flows through an expected path and prevent any accidental or intentional modifications that may lead to uncontrolled network traffic. An alarm should be triggered every time an AWS API call is performed to create, replace, delete, or disassociate a Route Table.

**External Reference:** CIS Amazon Web Services Foundations Benchmark v7.0.0, Section 5.13

**Evidence**

If you are using CloudTrails and CloudWatch, perform the following to ensure that there is at least one active multi-region CloudTrail with prescribed metric filters and alarms configured:



1. Identify the log group name configured for use with active multi-region CloudTrail:
   * List all CloudTrails: `aws cloudtrail describe-trails`
   * Identify Multi region Cloudtrails: `Trails with "IsMultiRegionTrail" set to true`
   * From value associated with CloudWatchLogsLogGroupArn note `<cloudtrail_log_group_name>`

   Example: for CloudWatchLogsLogGroupArn that looks like `arn:aws:logs:<region>:<aws_account_number>:log-group:NewGroup:*`, `<cloudtrail_log_group_name>` would be `NewGroup`



   * Ensure Identified Multi region CloudTrail is active


   ```
   aws cloudtrail get-trail-status --name <Name of a Multi-region CloudTrail>
   ```


   ensure `IsLogging` is set to `TRUE`



   * Ensure identified Multi-region Cloudtrail captures all Management Events


   ```
   aws cloudtrail get-event-selectors --trail-name <trailname shown in describe-trails>
   ```


   Ensure there is at least one Event Selector for a Trail with `IncludeManagementEvents` set to `true` and `ReadWriteType` set to `All`



2. Get a list of all associated metric filters for this `<cloudtrail_log_group_name>`:


   ```
   aws logs describe-metric-filters --log-group-name "<cloudtrail_log_group_name>"

   ```



3. Ensure the output from the above command contains the following:


   ```
   "filterPattern": "{ ($.eventName = CreateRoute) || ($.eventName = CreateRouteTable) || ($.eventName = ReplaceRoute) || ($.eventName = ReplaceRouteTableAssociation) || ($.eventName = DeleteRouteTable) || ($.eventName = DeleteRoute) || ($.eventName = DisassociateRouteTable) }"

   ```



4. ` \
`Note the `<route_table_changes_metric>` value associated with the `filterPattern` found in step 3.
5. Get a list of CloudWatch alarms and filter on the `<route_table_changes_metric>` captured in step 4.


   ```
   aws cloudwatch describe-alarms --query 'MetricAlarms[?MetricName== `<route_table_changes_metric>`]'

   ```



6. ` \
`Note the `AlarmActions` value - this will provide the SNS topic ARN value.
7. Ensure there is at least one active subscriber to the SNS topic

   ```
   aws sns list-subscriptions-by-topic --topic-arn <sns_topic_arn>
   ```


   at least one subscription should have "SubscriptionArn" with valid aws ARN.


   ```
   Example of valid "SubscriptionArn": "arn:aws:sns:<region>:<aws_account_number>:<SnsTopicName>:<SubscriptionID>"
   ```


**Verification**

Evidence or test output indicates that there is at least one active multi-region CloudTrail with prescribed metric filters and alarms configured related to route table changes.

---

### 3.9.8 Ensure VPC changes are monitored
**Platform:** AWS

**Rationale:** CloudWatch is an AWS native service that allows you to observe and monitor resources and applications. CloudTrail Logs can also be sent to an external Security information and event management (SIEM) environment for monitoring and alerting.

VPCs in AWS are logically isolated virtual networks that can be used to launch AWS resources. Monitoring changes to VPC configuration will help ensure VPC traffic flow is not getting impacted. Changes to VPCs can impact network accessibility from the public internet and additionally impact VPC traffic flow to and from resources launched in the VPC.

**External Reference:** CIS Amazon Web Services Foundations Benchmark v7.0.0, Section 5.14

**Evidence**

If you are using CloudTrails and CloudWatch, perform the following to ensure that there is at least one active multi-region CloudTrail with prescribed metric filters and alarms configured:



1. Identify the log group name configured for use with active multi-region CloudTrail:
   * List all CloudTrails: `aws cloudtrail describe-trails`
   * Identify Multi region Cloudtrails: `Trails with "IsMultiRegionTrail" set to true`
   * From value associated with CloudWatchLogsLogGroupArn note `<cloudtrail_log_group_name>`

   Example: for CloudWatchLogsLogGroupArn that looks like `arn:aws:logs:<region>:<aws_account_number>:log-group:NewGroup:*`, `<cloudtrail_log_group_name>` would be `NewGroup`



   * Ensure Identified Multi region CloudTrail is active


   ```
   aws cloudtrail get-trail-status --name <Name of a Multi-region CloudTrail>
   ```


   ensure `IsLogging` is set to `TRUE`



   * Ensure identified Multi-region Cloudtrail captures all Management Events


   ```
   aws cloudtrail get-event-selectors --trail-name <trailname shown in describe-trails>
   ```


   Ensure there is at least one Event Selector for a Trail with `IncludeManagementEvents` set to `true` and `ReadWriteType` set to `All`



2. Get a list of all associated metric filters for this `<cloudtrail_log_group_name>`:


   ```
   aws logs describe-metric-filters --log-group-name "<cloudtrail_log_group_name>"

   ```



3. Ensure the output from the above command contains the following:


   ```
   "filterPattern": "{ ($.eventName = CreateVpc) || ($.eventName = DeleteVpc) || ($.eventName = ModifyVpcAttribute) || ($.eventName = AcceptVpcPeeringConnection) || ($.eventName = CreateVpcPeeringConnection) || ($.eventName = DeleteVpcPeeringConnection) || ($.eventName = RejectVpcPeeringConnection) || ($.eventName = AttachClassicLinkVpc) || ($.eventName = DetachClassicLinkVpc) || ($.eventName = DisableVpcClassicLink) || ($.eventName = EnableVpcClassicLink) }"

   ```



4. ` \
`Note the `<vpc_changes_metric>` value associated with the `filterPattern` found in step 3.
5. Get a list of CloudWatch alarms and filter on the `<vpc_changes_metric>` captured in step 4.


   ```
   aws cloudwatch describe-alarms --query 'MetricAlarms[?MetricName== `<vpc_changes_metric>`]'

   ```



6. ` \
`Note the `AlarmActions` value - this will provide the SNS topic ARN value.
7. Ensure there is at least one active subscriber to the SNS topic


   ```
   aws sns list-subscriptions-by-topic --topic-arn <sns_topic_arn>
   ```


   at least one subscription should have "SubscriptionArn" with valid aws ARN.


   ```
   Example of valid "SubscriptionArn": "arn:aws:sns:<region>:<aws_account_number>:<SnsTopicName>:<SubscriptionID>"
   ```


**Verification**

Evidence or test output indicates that there is at least one active multi-region CloudTrail with prescribed metric filters and alarms configured related to vpc changes.

---

### 3.9.9 Ensure AWS Organizations changes are monitored
**Platform:** AWS

**Rationale:** CloudWatch is an AWS native service that allows you to observe and monitor resources and applications. CloudTrail Logs can also be sent to an external Security information and event management (SIEM) environment for monitoring and alerting.

Monitoring AWS Organizations changes can help you prevent any unwanted, accidental or intentional modifications that may lead to unauthorized access or other security breaches. This monitoring technique helps you to ensure that any unexpected changes performed within your AWS Organizations can be investigated and any unwanted changes can be rolled back.

**External Reference:** CIS Amazon Web Services Foundations Benchmark v7.0.0, Section 5.15

**Evidence**

If you are using CloudTrails and CloudWatch, perform the following:



1. Ensure that there is at least one active multi-region CloudTrail with prescribed metric filters and alarms configured:
   * Identify the log group name configured for use with active multi-region CloudTrail:
   * List all CloudTrails:


   ```
   aws cloudtrail describe-trails

   ```



   * ` \
   `Identify Multi region Cloudtrails, Trails with `"IsMultiRegionTrail"` set to true
   * From value associated with CloudWatchLogsLogGroupArn note <cloudtrail_log_group_name> **Example:** for CloudWatchLogsLogGroupArn that looks like arn:aws:logs::<aws_account_number>:log-group:NewGroup:*, <cloudtrail_log_group_name> would be NewGroup
   * Ensure Identified Multi region CloudTrail is active:


   ```
   aws cloudtrail get-trail-status --name <Name of a Multi-region CloudTrail>
   ```


   Ensure `IsLogging` is set to `TRUE`



   * Ensure identified Multi-region Cloudtrail captures all Management Events:


   ```
   aws cloudtrail get-event-selectors --trail-name <trailname shown in describe-trails>

   ```



   * Ensure there is at least one Event Selector for a Trail with `IncludeManagementEvents` set to true and `ReadWriteType` set to `All`.
2. Get a list of all associated metric filters for this <cloudtrail_log_group_name>:


   ```
   aws logs describe-metric-filters --log-group-name "<cloudtrail_log_group_name>"

   ```



3. Ensure the output from the above command contains the following:


   ```
   "filterPattern": "{ ($.eventSource = organizations.amazonaws.com) && (($.eventName = "AcceptHandshake") || ($.eventName = "AttachPolicy") || ($.eventName = "CreateAccount") || ($.eventName = "CreateOrganizationalUnit") || ($.eventName = "CreatePolicy") || ($.eventName = "DeclineHandshake") || ($.eventName = "DeleteOrganization") || ($.eventName = "DeleteOrganizationalUnit") || ($.eventName = "DeletePolicy") || ($.eventName = "DetachPolicy") || ($.eventName = "DisablePolicyType") || ($.eventName = "EnablePolicyType") || ($.eventName = "InviteAccountToOrganization") || ($.eventName = "LeaveOrganization") || ($.eventName = "MoveAccount") || ($.eventName = "RemoveAccountFromOrganization") || ($.eventName = "UpdatePolicy") || ($.eventName = "UpdateOrganizationalUnit")) }"

   ```



4. ` \
`Note the `<organizations_changes>` value associated with the filterPattern found in step 3.
5. Get a list of CloudWatch alarms and filter on the `<organizations_changes>` captured in step 4:


   ```
   aws cloudwatch describe-alarms --query 'MetricAlarms[?MetricName== `<organizations_changes>`]'

   ```



6. ` \
`Note the AlarmActions value - this will provide the SNS topic ARN value.
7. Ensure there is at least one active subscriber to the SNS topic:


   ```
   aws sns list-subscriptions-by-topic --topic-arn <sns_topic_arn>
   ```


   at least one subscription should have "SubscriptionArn" with valid aws ARN. Example of valid "SubscriptionArn":


   ```
   "arn:aws:sns:<region>:<aws_account_number>:<SnsTopicName>:<SubscriptionID>"
   ```


**Verification**

Evidence or test output indicates that there is at least one active multi-region CloudTrail with prescribed metric filters and alarms configured related to changes to AWS organizations.

---

### 3.9.12 Ensure security group changes are monitored
**Platform:** AWS

**Rationale:** Monitoring security group changes helps detect unauthorized modifications to network access controls. Real-time monitoring of API calls related to security group modifications provides visibility into potential security misconfigurations.

**External Reference:** CIS Amazon Web Services Foundations Benchmark v7.0.0, Section 5.10

**Evidence**

**From Console:**

1. Navigate to `CloudWatch` > `Logs` > `Metric filters`.
2. Verify a metric filter exists for the CloudTrail log group with a filter pattern matching security group change events (AuthorizeSecurityGroupIngress, AuthorizeSecurityGroupEgress, RevokeSecurityGroupIngress, RevokeSecurityGroupEgress, CreateSecurityGroup, DeleteSecurityGroup).
3. Verify an alarm exists for the metric.
4. Verify the alarm has an SNS topic with at least one active subscriber.

**Verification**

Evidence or test output indicates that a metric filter, alarm, and SNS subscriber are configured for security group change events.

---

### 3.9.13 Ensure Network Access Control Lists (NACL) changes are monitored
**Platform:** AWS

**Rationale:** Monitoring NACL changes helps detect unauthorized modifications to network-level access controls. NACLs operate at the subnet level and changes could impact network security across multiple resources.

**External Reference:** CIS Amazon Web Services Foundations Benchmark v7.0.0, Section 5.11

**Evidence**

**From Console:**

1. Navigate to `CloudWatch` > `Logs` > `Metric filters`.
2. Verify a metric filter exists for the CloudTrail log group with a filter pattern matching NACL change events (CreateNetworkAcl, CreateNetworkAclEntry, DeleteNetworkAcl, DeleteNetworkAclEntry, ReplaceNetworkAclEntry, ReplaceNetworkAclAssociation).
3. Verify an alarm exists for the metric.
4. Verify the alarm has an SNS topic with at least one active subscriber.

**Verification**

Evidence or test output indicates that a metric filter, alarm, and SNS subscriber are configured for NACL change events.

## 3.10 Collect Audit Logs

### Description

Collect audit logs. Ensure that logging, per the enterprise’s audit log management process, has been enabled across enterprise assets and that logs are retained for at least a minimum period of time.


### Rationale

Having log files of what actions have taken place by users and also system events is fundamental to being able to detect security events.


### Audit

---

### 3.10.6 Ensure That Audit Logs are retained for a Minimum of 90 Days
**Platform:** AWS

**Rationale:** It is necesary to retain logs for a minimum time frame for security purposes (e.g., looking for evidence of exploitation given a potential vulnerability)

**External Reference:** CIS Controls v8, Section 8.10

**Evidence**

**From Console:**
1. Open the CloudWatch Console at [https://console.aws.amazon.com/cloudwatch/](https://console.aws.amazon.com/cloudwatch/)
2. Navigate to `Logs` > `Log groups`
3. Click on the name of each log group used for audit logs
4. Check the `Retention` attribute value in the `Log Group Details` section and ensure that it is set to a value >= 90 days. `Never expire` is also valid.

**From Command Line:**

1. List log groups
```
aws logs describe-log-groups --output table --query "logGroups[*].logGroupName"
```
2. For each bucket used for audit logs, query the retention period
```
aws logs describe-log-groups --log-group-name-prefix <log group name> --query "logGroups[*].retentionInDays"
```
3. Check the `Retention period` value to ensure that it is set to a value >= 90 days
4. Repeat steps above for each in-use region



**Verification**

Evidence or test output indicates that CloudWatch log groups that store audit logs are configured with a retention period of 90 days or greater.

## 3.11 Collect Detailed Audit Logs

### Description

Configure detailed audit logging for enterprise assets containing confidential data. Include event source, date, username, timestamp, source addresses, destination addresses, and other useful elements that could assist in a forensic investigation.


### Rationale

Detailed logs with timestamps provide a record of user activity, system events, and application actions. This allows administrators to identify suspicious activity, potential security breaches, and unauthorized access attempts.


### Audit

---

### 3.11.1 Ensure CloudTrail is enabled in all regions
**Platform:** AWS

**Rationale:** The AWS API call history produced by CloudTrail enables security analysis, resource change tracking, and compliance auditing. Additionally,



* ensuring that a multi-regions trail exists will ensure that unexpected activity occurring in otherwise unused regions is detected
* ensuring that a multi-regions trail exists will ensure that `Global Service Logging` is enabled for a trail by default to capture recording of events generated on AWS global services
* for a multi-regions trail, ensuring that management events configured for all types of Read/Writes ensures recording of management operations that are performed on all resources in an AWS account.

**External Reference:** CIS Amazon Web Services Foundations Benchmark v7.0.0, Section 4.1

**Evidence**

Perform the following to determine if CloudTrail is enabled for all regions:

**From Console:**



1. Sign in to the AWS Management Console and open the CloudTrail console at [https://console.aws.amazon.com/cloudtrail](https://console.aws.amazon.com/cloudtrail)
2. Click on `Trails` on the left navigation pane
* You will be presented with a list of trails across all regions
1. Ensure at least one Trail has `All` specified in the `Region` column
2. Click on a trail via the link in the _Name_ column
3. Ensure `Logging` is set to `ON`
4. Ensure `Apply trail to all regions` is set to `Yes`
5. In section `Management Events` ensure `Read/Write Events` set to `ALL`

**From Command Line:**


```
 aws cloudtrail describe-trails
```


Ensure `IsMultiRegionTrail` is set to `true`


```
aws cloudtrail get-trail-status --name <trailname shown in describe-trails>
```


Ensure `IsLogging` is set to `true`


```
aws cloudtrail get-event-selectors --trail-name <trailname shown in describe-trails>
```


Ensure there is at least one Event Selector for a Trail with `IncludeManagementEvents` set to `true` and `ReadWriteType` set to `All`

**Verification**

Evidence or test output indicates that CloudTrail is enabled in all regions.

---

### 3.11.2 REMOVED — Retired in CIS v7.0.0

**Status:** Removed — This requirement (Ensure CloudTrail trails are integrated with CloudWatch Logs) was retired in CIS AWS Foundations Benchmark v7.0.0 (previously CIS v2.0.0 Section 3.4).

---

### 3.11.18 Ensure all AWS-managed web front-end services have access logging enabled
**Platform:** AWS

**Rationale:** Ensuring access logging is enabled on web-facing services like CloudFront distributions, Application Load Balancers, and API Gateways provides visibility into incoming requests. These logs are essential for security monitoring, incident response, and compliance requirements.

**External Reference:** CIS Amazon Web Services Foundations Benchmark v7.0.0, Section 4.10

**Evidence**

**From Console:**

1. **CloudFront:** Navigate to CloudFront > Distributions. For each distribution, verify that `Standard logging` is set to `On`.
2. **ALB/NLB:** Navigate to EC2 > Load Balancers. For each load balancer, check the `Attributes` tab and verify `Access logs` is `Enabled`.
3. **API Gateway:** Navigate to API Gateway. For each API, verify that logging is configured in the Stage settings.

**From Command Line:**

1. Check CloudFront distributions:
```
aws cloudfront get-distribution --id <dist_id> --query 'Distribution.DistributionConfig.Logging.Enabled'
```

2. Check ELBv2 load balancers:
```
aws elbv2 describe-load-balancer-attributes --load-balancer-arn <lb_arn> --query "Attributes[?Key=='access_logs.s3.enabled'].Value"
```

**Verification**

Evidence or test output indicates that all AWS-managed web front-end services have access logging enabled.

# 4 Networking
## 4.2 Establish and Maintain a Secure Configuration Process for Network Infrastructure

### Description

Establish and maintain a secure configuration process for network devices. Review and update documentation annually, or when significant enterprise changes occur that could impact this Safeguard.


### Rationale

This CIS Control provides guidance for securing hardware and software. As delivered by the CSP, the default configurations for operating systems and applications are normally geared toward ease-of-deployment and ease-of-use -- not security. Basic controls, open services and ports, default accounts or passwords, older (vulnerable) protocols, pre-installation of unneeded software -- all can be exploitable in their default state. Even if a strong initial configuration is developed and deployed in the cloud, it must be continually managed to avoid configuration drift as software is updated or patched, new security vulnerabilities are reported, and configurations are “tweaked” to allow the installation of new software or to support new operational requirements. If not, attackers will find opportunities to exploit both network- accessible services and client software.


### Audit

---

### 4.2.5 Ensure that EC2 Metadata Service only allows IMDSv2
**Platform:** AWS

**Rationale:** Allowing Version 1 of the service may open EC2 instances to Server-Side Request Forgery (SSRF) attacks, so Amazon recommends utilizing Version 2 for better instance security.

**External Reference:** CIS Amazon Web Services Foundations Benchmark v7.0.0, Section 6.7

**Evidence**

From Console:



1. Login to AWS Management Console and open the Amazon EC2 console using [https://console.aws.amazon.com/ec2/](https://console.aws.amazon.com/ec2/)
2. Under the Instances menu, select Instances.
3. For each Instance, select the instance, then choose Actions > Modify instance metadata options.
4. If the Instance metadata service is enabled, verify whether IMDSv2 is set to required.

From Command Line:



1. Use the describe-instances CLI command
2. Ensure for all ec2 instances that the metadata-options.http-tokens setting is set to required.
3. Repeat for all active regions.


```
aws ec2 describe-instances --filters "Name=metadata-options.http-tokens","Values=optional" "Name=metadata-options.state","Values=applied" --query "Reservations[*].Instances[*]."
```


**Verification**

Evidence or test output indicates that EC2 Metadata Service only allows IMSDv2.

## 4.3 Implement and Manage a Firewall on Servers

### Description

Implement and manage a firewall on servers, where supported. Example implementations include a virtual firewall, operating system firewall, or a third-party firewall agent.


### Rationale

Firewalls help to prevent unauthorized users from accessing servers or sending malicious payloads to those servers.


### Audit

---

### 4.3.5 REMOVED — Withdrawn in favor of 4.3.6 and 4.3.7

**Status:** Removed — This requirement has been withdrawn in favor of 4.3.6 and 4.3.7 (was: Ensure no Network ACLs allow ingress from 0.0.0.0/0 to remote server administration ports, AWS, CIS AWS v7.0.0 Section 6.2)

---

### 4.3.6 Ensure no security groups allow ingress from 0.0.0.0/0 to remote server administration ports
**Platform:** AWS

**Rationale:** Public access to remote server administration ports, such as 22 and 3389, increases resource attack surface and unnecessarily raises the risk of resource compromise.

**External Reference:** CIS Amazon Web Services Foundations Benchmark v7.0.0, Section 6.3

**Evidence**

Perform the following to determine if the account is configured as prescribed:



1. Login to the AWS Management Console at [https://console.aws.amazon.com/vpc/home](https://console.aws.amazon.com/vpc/home)
2. In the left pane, click `Security Groups`
3. For each security group, perform the following:
4. Select the security group
5. Click the `Inbound Rules` tab
6. Ensure no rule exists that has a port range that includes port `22`, `3389`, using the protocols TDP (6), UDP (17) or ALL (-1) or other remote server administration ports for your environment and has a `Source` of `0.0.0.0/0`
7. Repeat the above steps for each in-use region

**Note:** A Port value of `ALL` or a port range such as `0-1024` are inclusive of port `22`, `3389`, and other remote server administration ports.


**Verification**

Evidence or test output indicates that no security group allows ingress to port 22 or port 3389 from 0.0.0.0/0.

---

### 4.3.7 Ensure no security groups allow ingress from ::/0 to remote server administration ports
**Platform:** AWS

**Rationale:** Public access to remote server administration ports, such as 22 and 3389, increases resource attack surface and unnecessarily raises the risk of resource compromise.

**External Reference:** CIS Amazon Web Services Foundations Benchmark v7.0.0, Section 6.4

**Evidence**

Perform the following to determine if the account is configured as prescribed:



1. Login to the AWS Management Console at [https://console.aws.amazon.com/vpc/home](https://console.aws.amazon.com/vpc/home)
2. In the left pane, click `Security Groups`
3. For each security group, perform the following:
4. Select the security group
5. Click the `Inbound Rules` tab
6. Ensure no rule exists that has a port range that includes port `22`, `3389`, or other remote server administration ports for your environment and has a `Source` of `::/0`
7. Repeat the above steps for each in-use region

**Note:** A Port value of `ALL` or a port range such as `0-1024` are inclusive of port `22`, `3389`, and other remote server administration ports.


**Verification**

Evidence or test output indicates that no security group allows ingress to port 22 or port 3389 from ::/0

---

### 4.3.8 Ensure CIFS access is restricted to trusted networks to prevent unauthorized access
**Platform:** AWS

**Rationale:** Common Internet File System (CIFS) is a network file-sharing protocol. Unrestricted CIFS access on port 445 can expose file shares to unauthorized users, leading to data breaches. Security groups should not allow ingress from 0.0.0.0/0 or ::/0 on port 445.

**External Reference:** CIS Amazon Web Services Foundations Benchmark v7.0.0, Section 6.1.2

**Evidence**

**From Console:**

1. Login to the AWS Management Console
2. Navigate to the EC2 Dashboard and select `Security Groups` under `Network & Security`
3. For each security group, review the inbound rules
4. Check for rules that allow access from `0.0.0.0/0` or `::/0` on port 445

**From Command Line:**

1. List all security groups:

```
aws ec2 describe-security-groups --region <region>
```

2. Check for unrestricted CIFS access on port 445:

```
aws ec2 describe-security-groups --region <region> --group-ids <sg-id> --query "SecurityGroups[*].IpPermissions[?((IpProtocol=='-1') || (FromPort<=\`445\` && ToPort>=\`445\`))].{IpProtocol:IpProtocol,FromPort:FromPort,ToPort:ToPort,CIDRv4:IpRanges[*].CidrIp,CIDRv6:Ipv6Ranges[*].CidrIpv6}"
```

3. Look for `0.0.0.0/0` or `::/0` in the output. Repeat for all regions.

**Verification**

Evidence or test output indicates that no security group allows unrestricted CIFS access (port 445) from 0.0.0.0/0 or ::/0.

# 5 Storage
## 5.4 Encrypt Confidential Data at Rest

### Description

Encrypt confidential data at rest on servers, applications, and databases. Storage-layer encryption, also known as server-side encryption, meets the minimum requirement of this Safeguard. Additional encryption methods may include application-layer encryption, also known as client-side encryption, where access to the data storage device(s) does not permit access to the plain-text data.


### Rationale

Encryption at rest protects against some risks of unauthorized access to data, for example insecure disposal and reuse of storage media.


### Audit

---

### 5.4.1 Ensure EBS Volume Encryption is Enabled in all Regions
**Platform:** AWS

**Rationale:** Encrypting data at rest reduces the likelihood that it is unintentionally exposed and can nullify the impact of disclosure if the encryption remains unbroken.

**External Reference:** CIS Amazon Web Services Foundations Benchmark v7.0.0, Section 6.1.1

**Evidence**

**From Console:**



1. Login to AWS Management Console and open the Amazon EC2 console using [https://console.aws.amazon.com/ec2/](https://console.aws.amazon.com/ec2/)
2. Under `Account attributes`, click `EBS encryption`.
3. Verify `Always encrypt new EBS volumes` displays `Enabled`.
4. Review every region in-use.

**Note:** EBS volume encryption is configured per region.

**From Command Line:**



1. Run


```
aws --region <region> ec2 get-ebs-encryption-by-default

```



2. Verify that `"EbsEncryptionByDefault": true` is displayed.
3. Review every region in-use.

**Note:** EBS volume encryption is configured per region.

**Verification**

Evidence or test output indicates that all regions are configured such that EBS volume encryption is enabled.

---

### 5.4.2 Ensure that encryption is enabled for EFS file systems
**Platform:** AWS

**Rationale:** Data should be encrypted at rest to reduce the risk of a data breach via direct access to the storage device.

**External Reference:** CIS Amazon Web Services Foundations Benchmark v7.0.0, Section 3.3.1

**Evidence**

**From Console:**



1. Login to the AWS Management Console and Navigate to `Elastic File System (EFS) dashboard.
2. Select `File Systems` from the left navigation panel.
3. Each item on the list has a visible Encrypted field that displays data at rest encryption status.
4. Validate that this field reads `Encrypted` for all EFS file systems in all AWS regions.
5. Repeat the above steps for each in-use region

**From CLI:**



1. Run describe-file-systems command using custom query filters to list the identifiers of all AWS EFS file systems currently available within the selected region:


```
aws efs describe-file-systems --region <region> --output table --query 'FileSystems[*].FileSystemId'

```



2. The command output should return a table with the requested file system IDs.
3. Run describe-file-systems command using the ID of the file system that you want to examine as identifier and the necessary query filters:


```
aws efs describe-file-systems --region <region> --file-system-id <file-system-id from step 2 output> --query 'FileSystems[*].Encrypted'

```



4. The command output should return the file system encryption status true or false. If the returned value is `false`, the selected AWS EFS file system is not encrypted and if the returned value is `true`, the selected AWS EFS file system is encrypted.
5. Repeat the above steps for each in-use region

**Verification**

Evidence or test output indicates that all regions are configured such that EFS file systems are configured with encryption enabled.

## 5.5 Configure Data Access Control Lists

### Description

Configure data access control lists based on a user’s need to know. Apply data access control lists, also known as access permissions, to local and remote file systems, databases, and applications.


### Rationale

The principle of least privilege reduces the risk of unauthorized actions being taken in your systems.


### Audit

---

### 5.5.1 Ensure that S3 Buckets are configured with 'Block public access (bucket settings)'
**Platform:** AWS

**Rationale:** Amazon S3 `Block public access (bucket settings)` prevents the accidental or malicious public exposure of data contained within the respective bucket(s).

Amazon S3 `Block public access (account settings)` prevents the accidental or malicious public exposure of data contained within all buckets of the respective AWS account.

Whether blocking public access to all or some buckets is an organizational decision that should be based on data sensitivity, least privilege, and use case.

**External Reference:** CIS Amazon Web Services Foundations Benchmark v7.0.0, Section 3.1.4

**Evidence**

**If utilizing Block Public Access (bucket settings)**

**From Console:**



1. Login to AWS Management Console and open the Amazon S3 console using [https://console.aws.amazon.com/s3/](https://console.aws.amazon.com/s3/)
2. Select the Check box next to the Bucket.
3. Click on 'Edit public access settings'.
4. Ensure that block public access settings are set appropriately for this bucket
5. Repeat for all the buckets in your AWS account.

**From Command Line:**



1. List all of the S3 Buckets


```
aws s3 ls

```



2. Find the public access setting on that bucket


```
aws s3api get-public-access-block --bucket <name-of-the-bucket>
```


Output if Block Public access is enabled:


```
{
 "PublicAccessBlockConfiguration": {
 "BlockPublicAcls": true,
 "IgnorePublicAcls": true,
 "BlockPublicPolicy": true,
 "RestrictPublicBuckets": true
 }
}
```


If the output reads `false` for the separate configuration settings then refer to the remediation in the CIS Benchmark.

**If utilizing Block Public Access (account settings)**

**From Console:**



1. Login to AWS Management Console and open the Amazon S3 console using [https://console.aws.amazon.com/s3/](https://console.aws.amazon.com/s3/)
2. Choose `Block public access (account settings)`
3. Ensure that block public access settings are set appropriately for your AWS account.

**From Command Line:**

To check Public access settings for this account status, run the following command, `aws s3control get-public-access-block --account-id <ACCT_ID> --region <REGION_NAME>`

Output if Block Public access is enabled:


```
{
 "PublicAccessBlockConfiguration": {
 "IgnorePublicAcls": true,
 "BlockPublicPolicy": true,
 "BlockPublicAcls": true,
 "RestrictPublicBuckets": true
 }
}
```


If the output reads `false` for the separate configuration settings then refer to the remediation in the CIS Benchmark.

**Verification**

Evidence or test output indicates that all S3 buckets are configured such that the following configurations are set to true: `BlockPublicAcls`, `IgnorePublicAcls`, `BlockPublicPolicy`, and `RestrictPublicBuckets`.

# 6 Database Services
## 6.1 Use Standard Hardening Configuration Templates for Application Infrastructure

### Description

Use standard, industry-recommended hardening configuration templates for application infrastructure components. This includes underlying servers, databases, and web servers, and applies to cloud containers, Platform as a Service (PaaS) components, and SaaS components. Do not allow in-house developed software to weaken configuration hardening.


### Rationale

Industry-recommended hardening configuration templates reduce the attack surface area of your system and reduce the risk of configuration errors that could lead to a security incident.


### Audit

---

### 6.1.2 Ensure Multi-AZ deployments are used for enhanced availability in Amazon RDS
**Platform:** AWS

**Rationale:** Database availability is crucial for maintaining service uptime, particularly for applications critical to the business. Multi-AZ deployments provide enhanced availability and durability using synchronous replication to a standby instance in a different Availability Zone, with automatic failover in the event of infrastructure failure.

**External Reference:** CIS Amazon Web Services Foundations Benchmark v7.0.0, Section 3.2.4

**Evidence**

**From Console:**

1. Login to the AWS Management Console and open the RDS dashboard at `https://console.aws.amazon.com/rds/`
2. In the navigation pane, select `Databases`
3. Select each RDS instance and navigate to the `Configuration` tab
4. Under the `Availability` section, check the `Multi-AZ` status — it should display `Yes`

**From Command Line:**

1. Run the following command to list all RDS instances and their Multi-AZ status:

```
aws rds describe-db-instances --query 'DBInstances[*].[DBInstanceIdentifier,MultiAZ,Engine]' --output table
```

2. Verify that `MultiAZ` is `true` for all production database instances.

**Verification**

Evidence or test output indicates that Multi-AZ deployments are enabled for RDS instances. Note that the decision of which databases require Multi-AZ is context-dependent; development/test databases may not require Multi-AZ.

## 6.4 Encrypt Confidential Data at Rest

### Description

Encrypt confidential data at rest on servers, applications, and databases. Storage-layer encryption, also known as server-side encryption, meets the minimum requirement of this Safeguard. Additional encryption methods may include application-layer encryption, also known as client-side encryption, where access to the data storage device(s) does not permit access to the plain-text data.


### Rationale

Encryption at rest protects against some risks of unauthorized access to data, for example insecure disposal and reuse of storage media.


### Audit

---

### 6.4.1 Ensure that encryption-at-rest is enabled for RDS Instances
**Platform:** AWS

**Rationale:** Databases are likely to hold sensitive and critical data, it is highly recommended to implement encryption in order to protect your data from unauthorized access or disclosure. With RDS encryption enabled, the data stored on the instance's underlying storage, the automated backups, read replicas, and snapshots, are all encrypted.

**External Reference:** CIS Amazon Web Services Foundations Benchmark v7.0.0, Section 3.2.1; [Amazon Relational Database Service controls - AWS Security Hub](https://docs.aws.amazon.com/securityhub/latest/userguide/rds-controls.html#rds-3)

**Evidence**

**From Console:**



1. Login to the AWS Management Console and open the RDS dashboard at [https://console.aws.amazon.com/rds/](https://console.aws.amazon.com/rds/)
2. In the navigation pane, under the RDS dashboard, click `Databases`.
3. Select the RDS Instance that you want to examine
4. Click `Instance Name` to see details, then click on `Configuration` tab.
5. Under the Configuration Details section, In Storage pane search for the `Encryption Enabled` Status.
6. If the current status is set to `Disabled`, Encryption is not enabled for the selected RDS Instance database instance.
7. Repeat steps 3 to 7 to verify encryption status of other RDS Instances in the same region.
8. Change region from the top of the navigation bar and repeat audit for other regions.

**From Command Line:**



1. Run `describe-db-instances` command to list all RDS Instance database names, available in the selected AWS region, Output will return each Instance database identifier-name.


```
aws rds describe-db-instances --region <region-name> --query 'DBInstances[*].DBInstanceIdentifier'

```



2. Run again `describe-db-instances` command using the RDS Instance identifier returned earlier, to determine if the selected database instance is encrypted, The command output should return the encryption status `True` Or `False`.


```
aws rds describe-db-instances --region <region-name> --db-instance-identifier <DB-Name> --query 'DBInstances[*].StorageEncrypted'

```



3. If the StorageEncrypted parameter value is `False`, Encryption is not enabled for the selected RDS database instance.
4. Repeat steps 1 to 3 for auditing each RDS Instance and change Region to verify for other regions

**Verification**

Evidence or test output indicates that all RDS instances are configured with encryption at rest enabled.

## 6.5 Configure Data Access Control Lists

### Description

Configure data access control lists based on a user’s need to know. Apply data access control lists, also known as access permissions, to local and remote file systems, databases, and applications.


### Rationale

The principle of least privilege reduces the risk of unauthorized actions being taken in your systems.


### Audit

---

### 6.5.1 Ensure that public access is not given to RDS Instance
**Platform:** AWS

**Rationale:** Ensure that no public-facing RDS database instances are provisioned in your AWS account and restrict unauthorized access in order to minimize security risks. When the RDS instance allows unrestricted access (0.0.0.0/0), everyone and everything on the Internet can establish a connection to your database and this can increase the opportunity for malicious activities such as brute force attacks, PostgreSQL injections, or DoS/DDoS attacks.

**External Reference:** CIS Amazon Web Services Foundations Benchmark v7.0.0, Section 3.2.3

**Evidence**

**From Console:**



1. Log in to the AWS management console and navigate to the RDS dashboard at [https://console.aws.amazon.com/rds/](https://console.aws.amazon.com/rds/).
2. Under the navigation panel, On the RDS Dashboard, click `Databases`.
3. Select the RDS instance that you want to examine.
4. Click `Instance Name` from the dashboard, Under `Connectivity and Security.
5. On the `Security`, check if the Publicly Accessible flag status is set to `Yes`, follow the below-mentioned steps to check database subnet access.
   * In the `networking` section, click the subnet link available under `Subnets`
   * The link will redirect you to the VPC Subnets page.
   * Select the subnet listed on the page and click the `Route Table` tab from the dashboard bottom panel. If the route table contains any entries with the destination `CIDR block set to 0.0.0.0/0` and with an `Internet Gateway` attached.
   * The selected RDS database instance was provisioned inside a public subnet, therefore is not running within a logically isolated environment and can be accessible from the Internet.
6. Repeat steps no. 4 and 5 to determine the type (public or private) and subnet for other RDS database instances provisioned in the current region.
7. Change the AWS region from the navigation bar and repeat the audit process for other regions.

**From Command Line:**



1. Run `describe-db-instances` command to list all RDS database names, available in the selected AWS region:


```
aws rds describe-db-instances --region <region-name> --query 'DBInstances[*].DBInstanceIdentifier'

```



2. The command output should return each database instance `identifier`.
3. Run again `describe-db-instances` command using the `PubliclyAccessible` parameter as query filter to reveal the database instance Publicly Accessible flag status:


```
aws rds describe-db-instances --region <region-name> --db-instance-identifier <db-instance-name> --query 'DBInstances[*].PubliclyAccessible'

```



4. Check for the Publicly Accessible parameter status, If the Publicly Accessible flag is set to `Yes`. Then selected RDS database instance is publicly accessible and insecure, follow the below-mentioned steps to check database subnet access
5. Run again `describe-db-instances` command using the RDS database instance identifier that you want to check and appropriate filtering to describe the VPC subnet(s) associated with the selected instance:


```
aws rds describe-db-instances --region <region-name> --db-instance-identifier <db-name> --query 'DBInstances[*].DBSubnetGroup.Subnets[]'

```



   * The command output should list the subnets available in the selected database subnet group.
6. Run `describe-route-tables` command using the ID of the subnet returned at the previous step to describe the routes of the VPC route table associated with the selected subnet:


```
aws ec2 describe-route-tables --region <region-name> --filters "Name=association.subnet-id,Values=<SubnetID>" --query 'RouteTables[*].Routes[]'

```



   * If the command returns the route table associated with database instance subnet ID. Check the `GatewayId` and `DestinationCidrBlock` attributes values returned in the output. If the route table contains any entries with the `GatewayId` value set to `igw-xxxxxxxx` and the `DestinationCidrBlock` value set to `0.0.0.0/0`, the selected RDS database instance was provisioned inside a public subnet.
   * Or
   * If the command returns empty results, the route table is implicitly associated with subnet, therefore the audit process continues with the next step
7. Run again `describe-db-instances` command using the RDS database instance identifier that you want to check and appropriate filtering to describe the VPC ID associated with the selected instance:


```
aws rds describe-db-instances --region <region-name> --db-instance-identifier <db-name> --query 'DBInstances[*].DBSubnetGroup.VpcId'

```



   * The command output should show the VPC ID in the selected database subnet group
8. Now run `describe-route-tables` command using the ID of the VPC returned at the previous step to describe the routes of the VPC main route table implicitly associated with the selected subnet:


```
aws ec2 describe-route-tables --region <region-name> --filters "Name=vpc-id,Values=<VPC-ID>" "Name=association.main,Values=true" --query 'RouteTables[*].Routes[]'

```



   * The command output returns the VPC main route table implicitly associated with database instance subnet ID. Check the `GatewayId` and `DestinationCidrBlock` attributes values returned in the output. If the route table contains any entries with the `GatewayId` value set to `igw-xxxxxxxx` and the `DestinationCidrBlock` value set to `0.0.0.0/0`, the selected RDS database instance was provisioned inside a public subnet, therefore is not running within a logically isolated environment and does not adhere to AWS security best practices.

**Verification**

Evidence or test output indicates that no RDS instance allows Public Accessibility.

## 6.12 Perform Automated Application Patch Management

### Description

Perform application updates on enterprise assets through automated patch management on a monthly, or more frequent, basis.


### Rationale

Patching remediates known vulnerabilities. Using automation makes this process routine and reduces the window of opportunity for attackers.


### Audit

---

### 6.12.1 Ensure Auto Minor Version Upgrade feature is Enabled for RDS Instances
**Platform:** AWS

**Rationale:** AWS RDS will occasionally deprecate minor engine versions and provide new ones for an upgrade. When the last version number within the release is replaced, the version changed is considered minor. With Auto Minor Version Upgrade feature enabled, the version upgrades will occur automatically during the specified maintenance window so your RDS instances can get the new features, bug fixes, and security patches for their database engines.

**External Reference:** CIS Amazon Web Services Foundations Benchmark v7.0.0, Section 3.2.2

**Evidence**

**From Console:**



1. Log in to the AWS management console and navigate to the RDS dashboard at [https://console.aws.amazon.com/rds/](https://console.aws.amazon.com/rds/).
2. In the left navigation panel, click on `Databases`.
3. Select the RDS instance
4. Click on the `Maintenance and backups` panel.
5. Under the `Maintenance` section, search for the Auto Minor Version Upgrade status.
   * If the current status is set to `Disabled`, means the feature is not set and the minor engine upgrades released will not be applied to the selected RDS instance

6. Repeat the above steps for each in-use region

**From Command Line:**



1. Run `describe-db-instances` command to list all RDS database names, available in the selected AWS region:


```
aws rds describe-db-instances --region <regionName> --query 'DBInstances[*].DBInstanceIdentifier'

```



2. The command output should return each database instance identifier.
3. Run again `describe-db-instances` command using the RDS instance identifier returned earlier to determine the Auto Minor Version Upgrade status for the selected instance:


```
aws rds describe-db-instances --region <regionName> --db-instance-identifier <dbInstanceIdentifier> --query 'DBInstances[*].AutoMinorVersionUpgrade'

```



4. The command output should return the feature current status. If the current status is set to `true`, the feature is enabled and the minor engine upgrades will be applied to the selected RDS instance.
5. Repeat the above steps for each in-use region

**Verification**

Evidence or test output indicates that auto minor version update feature is enabled for all RDS instances.

## 6.15 Collect Detailed Audit Logs

### Description

Configure detailed audit logging for enterprise assets containing confidential data. Include event source, date, username, timestamp, source addresses, destination addresses, and other useful elements that could assist in a forensic investigation.


### Rationale

Detailed logs with timestamps provide a record of user activity, system events, and application actions. This allows administrators to identify suspicious activity, potential security breaches, and unauthorized access attempts.


### Audit

---

### 6.15.8 Database logging should be enabled
**Platform:** AWS

**Rationale:** RDS databases should have relevant logs enabled. Database logging provides detailed records of requests made to RDS. Database logs can assist with security and access audits and can help to diagnose availability issues.

**External Reference:** [AWS Security Hub - RDS.9](https://docs.aws.amazon.com/securityhub/latest/userguide/rds-controls.html#rds-9)

**Evidence**

**From Command Line:**

1. Run `describe-db-instances` command list the names of database instances available in the each in-use AWS region
```
aws rds describe-db-instances
  --region us-east-1
  --output table
  --query 'DBInstances[?Engine==`mysql`].DBInstanceIdentifier | []'
```
Note: if other database engines are in use, e.g., PostgreSQL, adjust the command above to list all instances.

2. Run `describe-db-instances` command using the name of the MySQL database and custom query filters to describe the log types that the selected database instance is configured to export to Amazon CloudWatch Logs:
```
aws rds describe-db-instances
  --region us-east-1
  --db-instance-identifier database-id
  --query 'DBInstances[*].EnabledCloudwatchLogsExports'
```
If the `describe-db-instances` command output returns an empty array (i.e. `[]`), the required logs are not published to Amazon CloudWatch Logs, therefore the Log Exports feature is not enabled for the selected Amazon RDS database instance.

Repeat steps #1 and #2 for every region+database.

**Verification**

Evidence or test output indicates that database logging is enabled for all database instances.
