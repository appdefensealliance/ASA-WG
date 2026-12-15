# App Defense Alliance Cloud App and Config Audit Summary
## Audit Requirements Per Platform

Version 1.0 - 10-OCT 24




# Table of Contents
[Overview](#overview)

[1 AWS](#aws)

[2 Azure](#azure)

[3 Google](#google)

[4 OCI](#4-oci)

[5 IBM Cloud](#5-ibm-cloud)

[6 Alibaba Cloud](#6-alibaba-cloud)

[7 Tencent Cloud](#7-tencent-cloud)

[8 Snowflake](#8-snowflake)


# Overview
This document provides a summary of the audit requirements sorted by platforms and is meant to be used as a supplement to the Cloud App and Config Specification and Cloud App and Config Test Guide.


# 1 AWS
| Spec | CIS 7.1.0 | Description |
|---|-------|----------|
| [1.2.1](Test%20Guides/AWS%20Test%20Guide.md#121-ensure-that-all-aws-lambda-functions-are-configured-to-use-a-current-not-deprecated-runtime) | Custom | Ensure that all AWS Lambda functions are configured to use a current (not deprecated) runtime |
| [2.2.1](Test%20Guides/AWS%20Test%20Guide.md#221-ensure-a-support-role-has-been-created-to-manage-incidents-with-aws-support) | 2.15 | Ensure a support role has been created to manage incidents with AWS Support |
| [2.3.1](Test%20Guides/AWS%20Test%20Guide.md#231-maintain-current-contact-details) | 2.2 | Maintain current contact details |
| [2.3.2](Test%20Guides/AWS%20Test%20Guide.md#232-ensure-security-contact-information-is-registered) | 2.3 | Ensure security contact information is registered |
| [2.7.1](Test%20Guides/AWS%20Test%20Guide.md#271-ensure-no-root-user-account-access-key-exists) | 2.4 | Ensure no 'root' user account access key exists |
| [2.7.3](Test%20Guides/AWS%20Test%20Guide.md#273-ensure-iam-policies-that-allow-full--administrative-privileges-are-not-attached) | 2.14 | Ensure IAM policies that allow full "\*:\*" administrative privileges are not attached |
| [2.7.7](Test%20Guides/AWS%20Test%20Guide.md#277-ensure-access-to-awscloudshellfullaccess-is-restricted) | 2.20 | Ensure access to AWSCloudShellFullAccess is restricted |
| [2.7.8](Test%20Guides/AWS%20Test%20Guide.md#278-ensure-aws-resource-policies-do-not-allow-unrestricted-access-using-principal) | 2.21 | Ensure AWS resource policies do not allow unrestricted access using "Principal": "*" |
| [2.8.2](Test%20Guides/AWS%20Test%20Guide.md#282-ensure-iam-password-policy-requires-minimum-length-of-14-or-greater) | 2.8 | Ensure IAM password policy requires minimum length of 14 or greater |
| [2.8.4](Test%20Guides/AWS%20Test%20Guide.md#284-ensure-access-keys-are-rotated-every-90-days-or-less) | 2.12 | Ensure access keys are rotated every 90 days or less |
| [2.8.5](Test%20Guides/AWS%20Test%20Guide.md#285-ensure-that-all-expired-ssltls-certificates-stored-in-aws-iam-are-removed) | 2.17 | Ensure that all expired SSL/TLS certificates stored in AWS IAM are removed |
| [2.9.1](Test%20Guides/AWS%20Test%20Guide.md#291-ensure-iam-password-policy-prevents-password-reuse) | 2.9 | Ensure IAM password policy prevents password reuse |
| [2.10.1](Test%20Guides/AWS%20Test%20Guide.md#2101-ensure-credentials-unused-for-45-days-or-greater-are-disabled) | 2.11 | Ensure credentials unused for 45 days or greater are disabled |
| [2.11.1](Test%20Guides/AWS%20Test%20Guide.md#2111-eliminate-use-of-the-root-user-for-administrative-and-daily-tasks) | 2.7 | Eliminate use of the 'root' user for administrative and daily tasks |
| [2.14.9](Test%20Guides/AWS%20Test%20Guide.md#2149-ensure-mfa-is-enabled-for-all-iam-users-that-have-a-console-password) | 2.10 | Ensure MFA is enabled for all IAM users that have a console password |
| [2.16.1](Test%20Guides/AWS%20Test%20Guide.md#2161-ensure-mfa-is-enabled-for-the-root-user-account) | 2.5 | Ensure MFA is enabled for the 'root' user account |
| [2.18.1](Test%20Guides/AWS%20Test%20Guide.md#2181-ensure-iam-users-receive-permissions-only-through-groups) | 2.13 | Ensure IAM Users Receive Permissions Only Through Groups |
| [3.4.1](Test%20Guides/AWS%20Test%20Guide.md#341-ensure-s3-bucket-access-logging-is-enabled-on-the-cloudtrail-s3-bucket) | 4.4 | Ensure S3 bucket access logging is enabled on the CloudTrail S3 bucket |
| [3.8.2](Test%20Guides/AWS%20Test%20Guide.md#382-ensure-that-iam-external-access-analyzer-is-enabled-for-all-regions) | 2.18 | Ensure that IAM External Access Analyzer is enabled for all regions |
| [3.9.1](Test%20Guides/AWS%20Test%20Guide.md#391-ensure-management-console-sign-in-without-mfa-is-monitored) | 5.2 | Ensure management console sign-in without MFA is monitored |
| [3.9.2](Test%20Guides/AWS%20Test%20Guide.md#392-ensure-usage-of-root-account-is-monitored) | 5.3 | Ensure usage of 'root' account is monitored |
| [3.9.3](Test%20Guides/AWS%20Test%20Guide.md#393-ensure-iam-policy-changes-are-monitored) | 5.4 | Ensure IAM policy changes are monitored |
| [3.9.4](Test%20Guides/AWS%20Test%20Guide.md#394-ensure-cloudtrail-configuration-changes-are-monitored) | 5.5 | Ensure CloudTrail configuration changes are monitored |
| [3.9.5](Test%20Guides/AWS%20Test%20Guide.md#395-ensure-s3-bucket-policy-changes-are-monitored) | 5.8 | Ensure S3 bucket policy changes are monitored |
| [3.9.6](Test%20Guides/AWS%20Test%20Guide.md#396-ensure-changes-to-network-gateways-are-monitored) | 5.12 | Ensure changes to network gateways are monitored |
| [3.9.7](Test%20Guides/AWS%20Test%20Guide.md#397-ensure-route-table-changes-are-monitored) | 5.13 | Ensure route table changes are monitored |
| [3.9.8](Test%20Guides/AWS%20Test%20Guide.md#398-ensure-vpc-changes-are-monitored) | 5.14 | Ensure VPC changes are monitored |
| [3.9.9](Test%20Guides/AWS%20Test%20Guide.md#399-ensure-aws-organizations-changes-are-monitored) | 5.15 | Ensure AWS Organizations changes are monitored |
| [3.10.6](Test%20Guides/AWS%20Test%20Guide.md#3106-ensure-that-audit-logs-are-retained-for-a-minimum-of-90-days) | Custom | Ensure That Audit Logs are retained for a Minimum of 90 Days |
| [3.11.1](Test%20Guides/AWS%20Test%20Guide.md#3111-ensure-cloudtrail-is-enabled-in-all-regions) | 4.1 | Ensure CloudTrail is enabled in all regions |
| [3.11.18](Test%20Guides/AWS%20Test%20Guide.md#31118-ensure-all-aws-managed-web-front-end-services-have-access-logging-enabled) | 4.10 | Ensure all AWS-managed web front-end services have access logging enabled |
| [4.2.5](Test%20Guides/AWS%20Test%20Guide.md#425-ensure-that-ec2-metadata-service-only-allows-imdsv2) | 6.7 | Ensure that EC2 Metadata Service only allows IMDSv2 |
| [4.3.6](Test%20Guides/AWS%20Test%20Guide.md#436-ensure-no-security-groups-allow-ingress-from-00000-to-remote-server-administration-ports) | 6.2 | Ensure no security groups allow ingress from 0.0.0.0/0 to remote server administration ports |
| [4.3.7](Test%20Guides/AWS%20Test%20Guide.md#437-ensure-no-security-groups-allow-ingress-from-0-to-remote-server-administration-ports) | 6.4 | Ensure no security groups allow ingress from ::/0 to remote server administration ports |
| [4.3.8](Test%20Guides/AWS%20Test%20Guide.md#438-ensure-cifs-access-is-restricted-to-trusted-networks-to-prevent-unauthorized-access) | 6.1.2 | Ensure CIFS access is restricted to trusted networks to prevent unauthorized access |
| [5.4.1](Test%20Guides/AWS%20Test%20Guide.md#541-ensure-ebs-volume-encryption-is-enabled-in-all-regions) | 6.1.1 | Ensure EBS Volume Encryption is Enabled in all Regions |
| [5.4.2](Test%20Guides/AWS%20Test%20Guide.md#542-ensure-that-encryption-is-enabled-for-efs-file-systems) | 3.3.1 | Ensure that encryption is enabled for EFS file systems |
| [5.5.1](Test%20Guides/AWS%20Test%20Guide.md#551-ensure-that-s3-buckets-are-configured-with-block-public-access-bucket-settings) | 3.1.4 | Ensure that S3 Buckets are configured with 'Block public access (bucket settings)' |
| [6.1.2](Test%20Guides/AWS%20Test%20Guide.md#612-ensure-multi-az-deployments-are-used-for-enhanced-availability-in-amazon-rds) | 3.2.4 | Ensure Multi-AZ deployments are used for enhanced availability in Amazon RDS |
| [6.4.1](Test%20Guides/AWS%20Test%20Guide.md#641-ensure-that-encryption-at-rest-is-enabled-for-rds-instances) | 3.2.1 | Ensure that encryption-at-rest is enabled for RDS Instances |
| [6.5.1](Test%20Guides/AWS%20Test%20Guide.md#651-ensure-that-public-access-is-not-given-to-rds-instance) | 3.2.3 | Ensure that public access is not given to RDS Instance |
| [6.12.1](Test%20Guides/AWS%20Test%20Guide.md#6121-ensure-auto-minor-version-upgrade-feature-is-enabled-for-rds-instances) | 3.2.2 | Ensure Auto Minor Version Upgrade feature is Enabled for RDS Instances |
| [6.15.8](Test%20Guides/AWS%20Test%20Guide.md#6158-database-logging-should-be-enabled) | Custom | Database logging should be enabled |

(-) ADA acceptance criteria is less restrictive than the CIS acceptance criteria.

(+) ADA acceptance criteria is more restrictive than the CIS acceptance criteria.


# 2 Azure
| Spec | CIS (v7.0.0 / v2.0.1) | Description |
|---|---|----------|
| [1.1.2](Test%20Guides/Azure%20Test%20Guide.md#112-ensure-virtual-machines-are-utilizing-managed-disks) | Compute 20.1 | Ensure Virtual Machines Are Utilizing Managed Disks |
| [1.1.3](Test%20Guides/Azure%20Test%20Guide.md#113-ensure-only-approved-extensions-are-installed-on-virtual-machines) | Compute 20.6 | Ensure Only Approved Extensions Are Installed on Virtual Machines |
| [1.2.2](Test%20Guides/Azure%20Test%20Guide.md#122-ensure-that-all-azure-functions-are-configured-to-use-a-current-not-deprecated-runtime) | Custom | Ensure that all Azure Functions are configured to use a current (not deprecated) runtime |
| [1.2.3](Test%20Guides/Azure%20Test%20Guide.md#123-ensure-that-php-version-is-the-latest-if-used-to-run-the-web-app) | Compute 2.1.3 | Ensure That 'PHP version' is the Latest, If Used to Run the Web App |
| [1.2.4](Test%20Guides/Azure%20Test%20Guide.md#124-ensure-that-python-version-is-the-latest-stable-version-if-used-to-run-the-web-app) | Compute 2.1.2 | Ensure that 'Python version' is the Latest Stable Version, if Used to Run the Web App |
| [1.2.5](Test%20Guides/Azure%20Test%20Guide.md#125-ensure-that-java-version-is-the-latest-if-used-to-run-the-web-app) | Compute 2.1.1 | Ensure that 'Java version' is the latest, if used to run the Web App |
| [1.2.6](Test%20Guides/Azure%20Test%20Guide.md#126-ensure-that-http-version-is-the-latest-if-used-to-run-the-web-app) | Compute 2.1.6 | Ensure that 'HTTP Version' is the Latest, if Used to Run the Web App |
| [1.3.1](Test%20Guides/Azure%20Test%20Guide.md#131-ensure-web-app-redirects-all-http-traffic-to-https-in-azure-app-service) | Compute 2.1.7 | Ensure Web App Redirects All HTTP traffic to HTTPS in Azure App Service |
| [1.3.2](Test%20Guides/Azure%20Test%20Guide.md#132-ensure-web-app-is-using-the-latest-version-of-tls-encryption) | Compute 2.1.8 | Ensure Web App is using the latest version of TLS encryption |
| [1.3.3](Test%20Guides/Azure%20Test%20Guide.md#133-ensure-ftp-deployments-are-disabled) | Compute 2.1.5 | Ensure FTP deployments are Disabled |
| [1.3.5](Test%20Guides/Azure%20Test%20Guide.md#135-ensure-end-to-end-tls-is-enabled-for-app-service-apps) | Compute 2.1.9 | Ensure End-to-End TLS Is Enabled for App Service Apps |
| [1.3.6](Test%20Guides/Azure%20Test%20Guide.md#136-ensure-end-to-end-tls-is-enabled-for-app-service-slots) | Compute 2.2.9 | Ensure End-to-End TLS Is Enabled for App Service Slots |
| [1.3.7](Test%20Guides/Azure%20Test%20Guide.md#137-ensure-end-to-end-tls-is-enabled-for-function-apps) | Compute 2.3.8 | Ensure End-to-End TLS Is Enabled for Function Apps |
| [1.3.8](Test%20Guides/Azure%20Test%20Guide.md#138-ensure-end-to-end-tls-is-enabled-for-function-app-slots) | Compute 2.4.8 | Ensure End-to-End TLS Is Enabled for Function App Slots |
| [1.3.9](Test%20Guides/Azure%20Test%20Guide.md#139-ensure-remote-debugging-is-disabled-for-app-service-apps) | Compute 2.1.10 | Ensure Remote Debugging Is Disabled for App Service Apps |
| [1.3.10](Test%20Guides/Azure%20Test%20Guide.md#1310-ensure-remote-debugging-is-disabled-for-app-service-slots) | Compute 2.2.10 | Ensure Remote Debugging Is Disabled for App Service Slots |
| [1.3.11](Test%20Guides/Azure%20Test%20Guide.md#1311-ensure-remote-debugging-is-disabled-for-function-apps) | Compute 2.3.9 | Ensure Remote Debugging Is Disabled for Function Apps |
| [1.3.12](Test%20Guides/Azure%20Test%20Guide.md#1312-ensure-remote-debugging-is-disabled-for-function-app-slots) | Compute 2.4.9 | Ensure Remote Debugging Is Disabled for Function App Slots |
| [1.3.13](Test%20Guides/Azure%20Test%20Guide.md#1313-ensure-app-service-environment-is-provisioned-with-v3-or-higher) | Compute 2.7 | Ensure App Service Environment Is Provisioned with v3 or Higher |
| [1.3.14](Test%20Guides/Azure%20Test%20Guide.md#1314-ensure-app-service-environment-has-tls-10-and-11-disabled) | Compute 2.9 | Ensure App Service Environment Has TLS 1.0 and 1.1 Disabled |
| [1.3.15](Test%20Guides/Azure%20Test%20Guide.md#1315-ensure-app-service-environment-has-cipher-suite-ordering-configured) | Compute 2.10 | Ensure App Service Environment Has Cipher Suite Ordering Configured |
| [1.3.16](Test%20Guides/Azure%20Test%20Guide.md#1316-ensure-ssl-is-configured-for-cyclecloud) | Compute 4.1 | Ensure SSL Is Configured for CycleCloud |
| [1.4.2](Test%20Guides/Azure%20Test%20Guide.md#142-ensure-batch-pool-disk-encryption-is-enabled) | Compute 15.2 | Ensure Batch Pool Disk Encryption Is Enabled |
| [1.4.3](Test%20Guides/Azure%20Test%20Guide.md#143-ensure-local-authentication-methods-for-batch-accounts-are-disabled) | Compute 15.3 | Ensure Local Authentication Methods for Batch Accounts Are Disabled |
| [1.4.4](Test%20Guides/Azure%20Test%20Guide.md#144-ensure-trusted-launch-is-enabled-on-virtual-machines) | Compute 20.10 | Ensure Trusted Launch Is Enabled on Virtual Machines |
| [1.4.5](Test%20Guides/Azure%20Test%20Guide.md#145-ensure-encryption-at-host-is-enabled-for-virtual-machines) | Compute 20.11 | Ensure Encryption at Host Is Enabled for Virtual Machines |
| [1.5.2](Test%20Guides/Azure%20Test%20Guide.md#152-ensure-public-network-access-is-disabled-for-app-service-apps) | Compute 2.1.14 | Ensure Public Network Access Is Disabled for App Service Apps |
| [1.5.3](Test%20Guides/Azure%20Test%20Guide.md#153-ensure-public-network-access-is-disabled-for-app-service-slots) | Compute 2.2.13 | Ensure Public Network Access Is Disabled for App Service Slots |
| [1.5.4](Test%20Guides/Azure%20Test%20Guide.md#154-ensure-public-network-access-is-disabled-for-function-apps) | Compute 2.3.13 | Ensure Public Network Access Is Disabled for Function Apps |
| [1.5.5](Test%20Guides/Azure%20Test%20Guide.md#155-ensure-public-network-access-is-disabled-for-function-app-slots) | Compute 2.4.12 | Ensure Public Network Access Is Disabled for Function App Slots |
| [1.5.6](Test%20Guides/Azure%20Test%20Guide.md#156-ensure-app-service-apps-are-integrated-with-a-virtual-network) | Compute 2.1.18 | Ensure App Service Apps Are Integrated with a Virtual Network |
| [1.5.7](Test%20Guides/Azure%20Test%20Guide.md#157-ensure-app-service-slots-are-integrated-with-a-virtual-network) | Compute 2.2.14 | Ensure App Service Slots Are Integrated with a Virtual Network |
| [1.5.8](Test%20Guides/Azure%20Test%20Guide.md#158-ensure-function-apps-are-integrated-with-a-virtual-network) | Compute 2.3.14 | Ensure Function Apps Are Integrated with a Virtual Network |
| [1.5.9](Test%20Guides/Azure%20Test%20Guide.md#159-ensure-function-app-slots-are-integrated-with-a-virtual-network) | Compute 2.4.13 | Ensure Function App Slots Are Integrated with a Virtual Network |
| [1.5.10](Test%20Guides/Azure%20Test%20Guide.md#1510-ensure-all-traffic-is-routed-through-vnet-for-app-service-apps) | Compute 2.1.20 | Ensure All Traffic Is Routed Through VNet for App Service Apps |
| [1.5.11](Test%20Guides/Azure%20Test%20Guide.md#1511-ensure-all-traffic-is-routed-through-vnet-for-app-service-slots) | Compute 2.2.16 | Ensure All Traffic Is Routed Through VNet for App Service Slots |
| [1.5.12](Test%20Guides/Azure%20Test%20Guide.md#1512-ensure-all-traffic-is-routed-through-vnet-for-function-apps) | Compute 2.3.16 | Ensure All Traffic Is Routed Through VNet for Function Apps |
| [1.5.13](Test%20Guides/Azure%20Test%20Guide.md#1513-ensure-all-traffic-is-routed-through-vnet-for-function-app-slots) | Compute 2.4.15 | Ensure All Traffic Is Routed Through VNet for Function App Slots |
| [1.5.14](Test%20Guides/Azure%20Test%20Guide.md#1514-ensure-private-vnets-are-used-for-container-instances) | Compute 3.1 | Ensure Private VNets Are Used for Container Instances |
| [1.5.15](Test%20Guides/Azure%20Test%20Guide.md#1515-ensure-a-managed-identity-is-used-for-container-instances) | Compute 3.2 | Ensure a Managed Identity Is Used for Container Instances |
| [1.5.16](Test%20Guides/Azure%20Test%20Guide.md#1516-ensure-least-privilege-for-container-instance-managed-identity) | Compute 3.3 | Ensure Least Privilege for Container Instance Managed Identity |
| [1.5.17](Test%20Guides/Azure%20Test%20Guide.md#1517-ensure-public-network-access-is-disabled-for-batch-accounts) | Compute 15.5 | Ensure Public Network Access Is Disabled for Batch Accounts |
| [1.5.18](Test%20Guides/Azure%20Test%20Guide.md#1518-ensure-vm-disk-network-access-is-not-set-to-enable-public-access) | Compute 20.4 | Ensure VM Disk Network Access Is Not Set to Enable Public Access |
| [1.5.19](Test%20Guides/Azure%20Test%20Guide.md#1519-ensure-vm-data-access-authentication-mode-is-enabled) | Compute 20.5 | Ensure VM Data Access Authentication Mode Is Enabled |
| [1.6.3](Test%20Guides/Azure%20Test%20Guide.md#163-ensure-managed-identities-are-configured-for-app-service-apps) | Compute 2.1.13 | Ensure Managed Identities Are Configured for App Service Apps |
| [1.6.4](Test%20Guides/Azure%20Test%20Guide.md#164-ensure-managed-identities-are-configured-for-app-service-slots) | Compute 2.2.12 | Ensure Managed Identities Are Configured for App Service Slots |
| [1.6.5](Test%20Guides/Azure%20Test%20Guide.md#165-ensure-managed-identities-are-configured-for-function-apps) | Compute 2.3.12 | Ensure Managed Identities Are Configured for Function Apps |
| [1.6.6](Test%20Guides/Azure%20Test%20Guide.md#166-ensure-managed-identities-are-configured-for-function-app-slots) | Compute 2.4.11 | Ensure Managed Identities Are Configured for Function App Slots |
| [2.1.1](Test%20Guides/Azure%20Test%20Guide.md#211-ensure-the-key-vault-is-recoverable) | Foundations 8.3.8 | Ensure the Key Vault is Recoverable |
| [2.1.2](Test%20Guides/Azure%20Test%20Guide.md#212-ensure-key-vault-public-network-access-is-disabled) | Foundations 8.3.11 | Ensure Key Vault Public Network Access is Disabled |
| [2.1.3](Test%20Guides/Azure%20Test%20Guide.md#213-ensure-purge-protection-is-set-to-enabled-for-azure-key-vault-managed-hsm) | Foundations 8.3.1.4 | Ensure 'Purge protection' is Set to 'Enabled' for Azure Key Vault Managed HSM |
| [2.5.1](Test%20Guides/Azure%20Test%20Guide.md#251-ensure-that-the-expiration-date-that-is-no-more-than-90-days-in-the-future-is-set-for-all-keys-in-rbac-key-vaults) | Foundations 8.3.2 | Ensure that the Expiration Date that is no more than 90 days in the future is set for all Keys in RBAC Key Vaults |
| [2.5.2](Test%20Guides/Azure%20Test%20Guide.md#252-ensure-that-the-expiration-date-that-is-no-more-than-90-days-in-the-future-is-set-for-all-keys-in-non-rbac-key-vaults) | Foundations 8.3.3 | Ensure that the Expiration Date that is no more than 90 days in the future is set for all Keys in Non-RBAC Key Vaults. |
| [2.5.3](Test%20Guides/Azure%20Test%20Guide.md#253-ensure-that-the-expiration-date-that-is-no-more-than-90-days-in-the-future-is-set-for-all-secrets-in-rbac-key-vaults) | Foundations 8.3.4 | Ensure that the Expiration Date that is no more than 90 days in the future is set for all Secrets in RBAC Key Vaults |
| [2.5.4](Test%20Guides/Azure%20Test%20Guide.md#254-ensure-that-the-expiration-date-that-is-no-more-than-90-days-in-the-future-is-set-for-all-secrets-in-non-rbac-key-vaults) | Foundations 8.3.5 | Ensure that the Expiration Date that is no more than 90 days in the future is set for all Secrets in Non-RBAC Key Vaults |
| [2.5.5](Test%20Guides/Azure%20Test%20Guide.md#255-ensure-certificate-validity-period-does-not-exceed-12-months) | Foundations 8.3.6 | Ensure Certificate Validity Period Does Not Exceed 12 Months |
| [2.7.23](Test%20Guides/Azure%20Test%20Guide.md#2723-ensure-the-default-management-group-for-new-subscriptions-is-not-the-root-management-group) | Foundations 5.8 | Ensure the default management group for new subscriptions is not the root management group |
| [2.7.24](Test%20Guides/Azure%20Test%20Guide.md#2724-ensure-the-default-network-access-rule-for-key-vaults-is-set-to-deny) | Foundations 8.3.10 | Ensure the Default Network Access Rule for Key Vaults is Set to Deny |
| [2.8.1](Test%20Guides/Azure%20Test%20Guide.md#281-ensure-security-defaults-is-enabled-on-azure-active-directory) | Foundations 5.1.1 | Ensure Security Defaults is enabled on Azure Active Directory |
| [2.8.9](Test%20Guides/Azure%20Test%20Guide.md#289-ensure-basic-auth-publishing-credentials-are-disabled-for-app-service-apps) | Compute 2.1.4 | Ensure Basic Auth Publishing Credentials Are Disabled for App Service Apps |
| [2.8.10](Test%20Guides/Azure%20Test%20Guide.md#2810-ensure-basic-auth-publishing-credentials-are-disabled-for-app-service-slots) | Compute 2.2.4 | Ensure Basic Auth Publishing Credentials Are Disabled for App Service Slots |
| [2.8.11](Test%20Guides/Azure%20Test%20Guide.md#2811-ensure-basic-auth-publishing-credentials-are-disabled-for-function-apps) | Compute 2.3.3 | Ensure Basic Auth Publishing Credentials Are Disabled for Function Apps |
| [2.8.12](Test%20Guides/Azure%20Test%20Guide.md#2812-ensure-basic-auth-publishing-credentials-are-disabled-for-function-app-slots) | Compute 2.4.3 | Ensure Basic Auth Publishing Credentials Are Disabled for Function App Slots |
| [2.10.2](Test%20Guides/Azure%20Test%20Guide.md#2102-ensure-guest-users-are-reviewed-on-a-regular-basis) | Foundations 5.3.2 | Ensure Guest Users Are Reviewed on a Regular Basis |
| [2.10.4](Test%20Guides/Azure%20Test%20Guide.md#2104-ensure-disabled-accounts-do-not-have-permissions) | Foundations 5.3.5 | Ensure Disabled Accounts Do Not Have Permissions |
| [2.10.5](Test%20Guides/Azure%20Test%20Guide.md#2105-ensure-tenant-creator-role-assignments-are-reviewed-periodically) | Foundations 5.3.6 | Ensure 'Tenant Creator' Role Assignments Are Reviewed Periodically |
| [2.11.4](Test%20Guides/Azure%20Test%20Guide.md#2114-ensure-that-no-custom-subscription-administrator-roles-exist) | Foundations 5.4 | Ensure That No Custom Subscription Administrator Roles Exist |
| [2.11.6](Test%20Guides/Azure%20Test%20Guide.md#2116-ensure-administrative-accounts-are-separate-and-cloud-only) | Foundations 5.3.1 | Ensure Administrative Accounts Are Separate and Cloud-Only |
| [2.11.7](Test%20Guides/Azure%20Test%20Guide.md#2117-ensure-user-access-administrator-role-assignment-is-restricted-and-limited) | Foundations 5.3.3 | Ensure User Access Administrator Role Assignment is Restricted and Limited |
| [2.11.8](Test%20Guides/Azure%20Test%20Guide.md#2118-ensure-a-regular-review-of-privileged-role-assignments-is-performed) | Foundations 5.3.4 | Ensure a Regular Review of Privileged Role Assignments is Performed |
| [2.11.28](Test%20Guides/Azure%20Test%20Guide.md#21128-ensure-there-are-between-2-and-3-subscription-owners) | Foundations 5.7 | Ensure there are between 2 and 3 Subscription Owners |
| [2.11.29](Test%20Guides/Azure%20Test%20Guide.md#21129-ensure-creating-management-groups-requires-write-permission-on-the-root-management-group) | Foundations 5.9 | Ensure creating management groups requires write permission on the root management group |
| [2.11.30](Test%20Guides/Azure%20Test%20Guide.md#21130-ensure-emergency-access-accounts-can-regain-azure-resource-access) | Foundations 5.10 | Ensure Emergency Access Accounts Can Regain Azure Resource Access |
| [2.14.2](Test%20Guides/Azure%20Test%20Guide.md#2142-ensure-that-require-multi-factor-authentication-to-register-or-join-devices-with-azure-ad-is-set-to-yes) | Foundations 5.1.2 | Ensure that 'Require Multi-Factor Authentication to register or join devices with Azure AD' is set to 'Yes' |
| [2.14.4](Test%20Guides/Azure%20Test%20Guide.md#2144-ensure-that-allow-users-to-remember-multi-factor-authentication-on-devices-they-trust-is-disabled) | Foundations 5.1.4 | Ensure that 'Allow users to remember multi-factor authentication on devices they trust' is Disabled |
| [2.14.10](Test%20Guides/Azure%20Test%20Guide.md#21410-ensure-that-multi-factor-authentication-is-enabled-for-all-users) | Foundations 5.1.3 | Ensure That Multi-Factor Authentication is Enabled for All Users |
| [2.18.2](Test%20Guides/Azure%20Test%20Guide.md#2182-ensure-all-non-privileged-role-assignments-are-reviewed-periodically) | Foundations 5.3.7 | Ensure All Non-Privileged Role Assignments Are Reviewed Periodically |
| [2.18.10](Test%20Guides/Azure%20Test%20Guide.md#21810-ensure-role-assignment-management-is-delegated-with-the-role-based-access-control-administrator-role-and-conditions) | Foundations 5.12 | Ensure Role Assignment Management is Delegated with the 'Role Based Access Control Administrator' Role and Conditions |
| [3.10.7](Test%20Guides/Azure%20Test%20Guide.md#3107-ensure-that-audit-logs-are-retained-for-a-minimum-of-90-days) | Custom | Ensure That Audit Logs are retained for a Minimum of 90 Days |
| [3.11.3](Test%20Guides/Azure%20Test%20Guide.md#3113-ensure-that-azure-monitor-resource-logging-is-enabled-for-all-services-that-manage-store-or-secure-confidential-data) | Foundations 6.1.4 | Ensure that Azure Monitor Resource Logging is Enabled for All Services that Manage, Store, or Secure Confidential Data |
| [3.11.4](Test%20Guides/Azure%20Test%20Guide.md#3114-ensure-that-logging-for-azure-key-vault-is-enabled) | Foundations 6.1.1.4 | Ensure that logging for Azure Key Vault is 'Enabled' |
| [3.11.5](Test%20Guides/Azure%20Test%20Guide.md#3115-ensure-that-activity-log-alert-exists-for-create-policy-assignment) | Foundations 6.1.2.1 | Ensure that Activity Log Alert exists for Create Policy Assignment |
| [3.11.6](Test%20Guides/Azure%20Test%20Guide.md#3116-ensure-that-activity-log-alert-exists-for-delete-policy-assignment) | Foundations 6.1.2.2 | Ensure that Activity Log Alert exists for Delete Policy Assignment |
| [3.11.7](Test%20Guides/Azure%20Test%20Guide.md#3117-ensure-that-activity-log-alert-exists-for-create-or-update-network-security-group) | Foundations 6.1.2.3 | Ensure that Activity Log Alert exists for Create or Update Network Security Group |
| [3.11.8](Test%20Guides/Azure%20Test%20Guide.md#3118-ensure-that-activity-log-alert-exists-for-delete-network-security-group) | Foundations 6.1.2.4 | Ensure that Activity Log Alert exists for Delete Network Security Group |
| [3.11.9](Test%20Guides/Azure%20Test%20Guide.md#3119-ensure-that-activity-log-alert-exists-for-create-or-update-security-solution) | Foundations 6.1.2.5 | Ensure that Activity Log Alert exists for Create or Update Security Solution |
| [3.11.10](Test%20Guides/Azure%20Test%20Guide.md#31110-ensure-that-activity-log-alert-exists-for-delete-security-solution) | Foundations 6.1.2.6 | Ensure that Activity Log Alert exists for Delete Security Solution |
| [3.11.11](Test%20Guides/Azure%20Test%20Guide.md#31111-ensure-that-activity-log-alert-exists-for-create-or-update-sql-server-firewall-rule) | Foundations 6.1.2.7 | Ensure that Activity Log Alert exists for Create or Update SQL Server Firewall Rule |
| [3.11.12](Test%20Guides/Azure%20Test%20Guide.md#31112-ensure-that-activity-log-alert-exists-for-delete-sql-server-firewall-rule) | Foundations 6.1.2.8 | Ensure that Activity Log Alert exists for Delete SQL Server Firewall Rule |
| [3.11.13](Test%20Guides/Azure%20Test%20Guide.md#31113-ensure-that-activity-log-alert-exists-for-create-or-update-public-ip-address-rule) | Foundations 6.1.2.9 | Ensure that Activity Log Alert exists for Create or Update Public IP Address rule |
| [3.11.14](Test%20Guides/Azure%20Test%20Guide.md#31114-ensure-that-activity-log-alert-exists-for-delete-public-ip-address-rule) | Foundations 6.1.2.10 | Ensure that Activity Log Alert exists for Delete Public IP Address rule |
| [3.11.15](Test%20Guides/Azure%20Test%20Guide.md#31115-ensure-a-diagnostic-setting-exists) | Foundations 6.1.1.1 | Ensure a Diagnostic Setting Exists |
| [3.11.16](Test%20Guides/Azure%20Test%20Guide.md#31116-ensure-diagnostic-setting-captures-appropriate-categories) | Foundations 6.1.1.2 | Ensure Diagnostic Setting Captures Appropriate Categories |
| [3.11.17](Test%20Guides/Azure%20Test%20Guide.md#31117-ensure-a-service-health-alert-exists) | Foundations 6.1.2.11 | Ensure a Service Health Alert Exists |
| [3.11.19](Test%20Guides/Azure%20Test%20Guide.md#31119-ensure-diagnostics-logs-are-enabled-for-batch-accounts) | Compute 15.7 | Ensure Diagnostics Logs Are Enabled for Batch Accounts |
| [3.11.24](Test%20Guides/Azure%20Test%20Guide.md#31124-ensure-that-activity-log-alert-exists-for-create-role-assignment) | Foundations 6.1.2.12 | Ensure that Activity Log Alert Exists for Create Role Assignment |
| [3.11.25](Test%20Guides/Azure%20Test%20Guide.md#31125-ensure-that-activity-log-alert-exists-for-delete-role-assignment) | Foundations 6.1.2.13 | Ensure that Activity Log Alert Exists for Delete Role Assignment |
| [3.11.26](Test%20Guides/Azure%20Test%20Guide.md#31126-ensure-that-activity-log-alert-exists-for-create-or-update-policy-exemption) | Foundations 6.1.2.14 | Ensure that Activity Log Alert Exists for Create or Update Policy Exemption |
| [3.11.27](Test%20Guides/Azure%20Test%20Guide.md#31127-ensure-that-activity-log-alert-exists-for-delete-diagnostic-setting) | Foundations 6.1.2.15 | Ensure that Activity Log Alert Exists for Delete Diagnostic Setting |
| [3.11.28](Test%20Guides/Azure%20Test%20Guide.md#31128-ensure-that-activity-log-alert-exists-for-delete-resource-lock) | Foundations 6.1.2.16 | Ensure that Activity Log Alert Exists for Delete Resource Lock |
| [3.11.29](Test%20Guides/Azure%20Test%20Guide.md#31129-ensure-that-activity-log-alert-exists-for-update-key-vault-access-policy) | Foundations 6.1.2.17 | Ensure that Activity Log Alert Exists for Update Key Vault Access Policy |
| [3.11.30](Test%20Guides/Azure%20Test%20Guide.md#31130-ensure-that-logging-for-azure-key-vault-managed-hsm-is-enabled) | Foundations 8.3.1.2 | Ensure that Logging for Azure Key Vault Managed HSM is 'Enabled' |
| [4.1.4](Test%20Guides/Azure%20Test%20Guide.md#414-ensure-the-ssl-policys-min-protocol-version-is-set-to-tlsv1_2-or-higher-on-azure-application-gateway) | Foundations 7.2.2 | Ensure the SSL Policy's 'Min protocol version' is Set to 'TLSv1_2' or Higher on Azure Application Gateway |
| [4.2.6](Test%20Guides/Azure%20Test%20Guide.md#426-ensure-public-ip-addresses-are-evaluated-periodically) | Foundations 7.3 | Ensure Public IP Addresses Are Evaluated Periodically |
| [4.2.14](Test%20Guides/Azure%20Test%20Guide.md#4214-ensure-shareable-link-is-disabled-on-azure-bastion-hosts) | Foundations 8.4.2 | Ensure 'Shareable Link' is Disabled on Azure Bastion Hosts |
| [4.2.15](Test%20Guides/Azure%20Test%20Guide.md#4215-ensure-azure-ddos-protection-is-enabled-on-public-ip-addresses) | Foundations 8.5 | Ensure Azure DDoS Protection is Enabled on Public IP Addresses |
| [4.3.1](Test%20Guides/Azure%20Test%20Guide.md#431-ensure-that-rdp-access-from-the-internet-is-evaluated-and-restricted) | Foundations 7.1.1 | Ensure that RDP access from the Internet is evaluated and restricted |
| [4.3.2](Test%20Guides/Azure%20Test%20Guide.md#432-ensure-that-ssh-access-from-the-internet-is-evaluated-and-restricted) | Foundations 7.1.5 | Ensure that SSH access from the Internet is evaluated and restricted |
| [4.3.9](Test%20Guides/Azure%20Test%20Guide.md#439-ensure-that-udp-access-from-the-internet-is-evaluated-and-restricted) | Foundations 7.1.4 | Ensure that UDP Access from the Internet is Evaluated and Restricted |
| [4.3.10](Test%20Guides/Azure%20Test%20Guide.md#4310-ensure-that-https-access-from-the-internet-is-evaluated-and-restricted) | Foundations 7.1.3 | Ensure that HTTP(S) Access from the Internet is Evaluated and Restricted |
| [4.3.11](Test%20Guides/Azure%20Test%20Guide.md#4311-ensure-that-all-subnets-have-a-network-security-group-associated) | Foundations 7.4 | Ensure that All Subnets Have a Network Security Group Associated |
| [4.3.13](Test%20Guides/Azure%20Test%20Guide.md#4313-ensure-application-gateway-uses-http2) | Foundations 7.2.1 | Ensure Application Gateway Uses HTTP/2 |
| [4.3.35](Test%20Guides/Azure%20Test%20Guide.md#4335-ensure-that-winrm-access-from-the-internet-is-evaluated-and-restricted) | Foundations 7.1.2 | Ensure that WinRM Access from the Internet is Evaluated and Restricted |
| [4.3.36](Test%20Guides/Azure%20Test%20Guide.md#4336-ensure-that-database-port-access-from-the-internet-is-evaluated-and-restricted) | Foundations 7.1.6 | Ensure that Database Port Access from the Internet is Evaluated and Restricted |
| [5.1.1](Test%20Guides/Azure%20Test%20Guide.md#511-ensure-soft-delete-is-enabled-for-azure-containers-and-blob-storage) | Foundations 9.1.1 | Ensure Soft Delete is Enabled for Azure Containers and Blob Storage |
| [5.1.2](Test%20Guides/Azure%20Test%20Guide.md#512-ensure-soft-delete-is-enabled-for-azure-file-shares) | Storage 7.2.1 | Ensure Soft Delete is Enabled for Azure File Shares |
| [5.1.3](Test%20Guides/Azure%20Test%20Guide.md#513-ensure-smb-protocol-version-is-311-for-file-shares) | Storage 7.2.3 | Ensure SMB Protocol Version is 3.1.1 for File Shares |
| [5.1.4](Test%20Guides/Azure%20Test%20Guide.md#514-ensure-smb-channel-encryption-is-enabled-for-file-shares) | Storage 7.2.2 | Ensure SMB Channel Encryption is Enabled for File Shares |
| [5.1.5](Test%20Guides/Azure%20Test%20Guide.md#515-ensure-soft-delete-is-enabled-for-azure-containers) | Storage 16.7 | Ensure Soft Delete is Enabled for Azure Containers |
| [5.2.1](Test%20Guides/Azure%20Test%20Guide.md#521-ensure-default-network-access-rule-for-storage-accounts-is-set-to-deny) | Foundations 9.2.1.2 | Ensure Default Network Access Rule for Storage Accounts is Set to Deny |
| [5.2.2](Test%20Guides/Azure%20Test%20Guide.md#522-ensure-public-network-access-is-disabled-for-storage-accounts) | Foundations 9.2.1.1 | Ensure Public Network Access is Disabled for Storage Accounts |
| [5.2.3](Test%20Guides/Azure%20Test%20Guide.md#523-ensure-cross-tenant-replication-is-disabled-for-storage-accounts) | Storage 16.12 | Ensure Cross-Tenant Replication Is Disabled for Storage Accounts |
| [5.3.1](Test%20Guides/Azure%20Test%20Guide.md#531-ensure-that-secure-transfer-required-is-set-to-enabled) | Foundations 9.2.3 | Ensure that 'Secure transfer required' is set to 'Enabled' |
| [5.3.2](Test%20Guides/Azure%20Test%20Guide.md#532-ensure-the-minimum-tls-version-for-storage-accounts-is-set-to-version-12) | Foundations 9.2.4 | Ensure the "Minimum TLS version" for storage accounts is set to "Version 1.2" |
| [5.5.2](Test%20Guides/Azure%20Test%20Guide.md#552-ensure-that-public-access-level-is-disabled-for-storage-accounts-with-blob-containers) | Foundations 9.2.5 | Ensure that 'Public access level' is disabled for storage accounts with blob containers |
| [5.5.5](Test%20Guides/Azure%20Test%20Guide.md#555-ensure-default-to-entra-authorization-in-the-azure-portal-is-enabled-for-storage) | Foundations 9.2.2.1 | Ensure Default to Entra Authorization in the Azure Portal Is Enabled for Storage |
| [5.6.1](Test%20Guides/Azure%20Test%20Guide.md#561-ensure-that-enable-key-rotation-reminders-is-enabled-for-each-storage-account) | Storage 16.1.1 | Ensure that 'Enable key rotation reminders' is enabled for each Storage Account |
| [5.7.1](Test%20Guides/Azure%20Test%20Guide.md#571-ensure-that-storage-account-access-keys-are-periodically-regenerated) | Storage 16.1.3 | Ensure that Storage Account Access Keys are Periodically Regenerated |
| [5.7.2](Test%20Guides/Azure%20Test%20Guide.md#572-ensure-storage-account-key-access-is-disabled) | Storage 16.1.7 | Ensure Storage Account Key Access is Disabled |
| [5.7.3](Test%20Guides/Azure%20Test%20Guide.md#573-ensure-arm-delete-locks-are-applied-to-storage-accounts) | Storage 16.14 | Ensure ARM Delete Locks Are Applied to Storage Accounts |
| [6.3.1](Test%20Guides/Azure%20Test%20Guide.md#631-ensure-enforce-ssl-connection-is-set-to-enabled-for-postgresql-database-server) | Database 6.10 | Ensure 'Enforce SSL connection' is set to 'ENABLED' for PostgreSQL Database Server |
| [6.3.2](Test%20Guides/Azure%20Test%20Guide.md#632-ensure-enforce-ssl-connection-is-set-to-enabled-for-standard-mysql-database-server) | Database 5.8 | Ensure 'Enforce SSL connection' is set to 'Enabled' for Standard MySQL Database Server |
| [6.3.3](Test%20Guides/Azure%20Test%20Guide.md#633-ensure-tls-version-is-set-to-tlsv12-for-mysql-flexible-database-server) | Database 5.9 | Ensure 'TLS Version' is set to 'TLSV1.2' for MySQL flexible Database Server |
| [6.3.5](Test%20Guides/Azure%20Test%20Guide.md#635-ensure-entra-id-authentication-is-configured-for-azure-cache-for-redis) | Database 2.1 | Ensure Entra ID Authentication Is Configured for Azure Cache for Redis |
| [6.3.6](Test%20Guides/Azure%20Test%20Guide.md#636-ensure-ssl-only-is-enabled-for-azure-cache-for-redis) | Database 2.2 | Ensure 'SSL Only' Is Enabled for Azure Cache for Redis |
| [6.3.7](Test%20Guides/Azure%20Test%20Guide.md#637-ensure-tls-12-or-higher-is-required-for-azure-cache-for-redis) | Database 2.3 | Ensure TLS 1.2 or Higher Is Required for Azure Cache for Redis |
| [6.3.8](Test%20Guides/Azure%20Test%20Guide.md#638-ensure-entra-id-only-authentication-is-enabled-for-mysql-flexible-server) | Database 5.2 | Ensure Entra ID-Only Authentication Is Enabled for MySQL Flexible Server |
| [6.3.9](Test%20Guides/Azure%20Test%20Guide.md#639-ensure-entra-id-only-authentication-is-enabled-for-postgresql-flexible-server) | Database 6.2 | Ensure Entra ID-Only Authentication Is Enabled for PostgreSQL Flexible Server |
| [6.3.10](Test%20Guides/Azure%20Test%20Guide.md#6310-ensure-ssl_min_protocol_version-is-set-to-tlsv12-for-postgresql-flexible-server) | Database 6.11 | Ensure 'ssl_min_protocol_version' Is Set to TLSv1.2 for PostgreSQL Flexible Server |
| [6.3.11](Test%20Guides/Azure%20Test%20Guide.md#6311-ensure-minimum-tls-version-is-set-to-12-for-azure-sql-database) | Database 9.8 | Ensure Minimum TLS Version Is Set to 1.2 for Azure SQL Database |
| [6.4.2](Test%20Guides/Azure%20Test%20Guide.md#642-ensure-that-data-encryption-is-set-to-on-on-a-sql-database) | Database 9.6 | Ensure that 'Data encryption' is set to 'On' on a SQL Database |
| [6.5.2](Test%20Guides/Azure%20Test%20Guide.md#652-ensure-no-azure-sql-databases-allow-ingress-from-00000-any-ip) | Database 9.3 | Ensure no Azure SQL Databases allow ingress from 0.0.0.0/0 (ANY IP) |
| [6.5.7](Test%20Guides/Azure%20Test%20Guide.md#657-ensure-local-authentication-is-disabled-for-cosmos-db) | Database 3.3 | Ensure Local Authentication Is Disabled for Cosmos DB |
| [6.6.4](Test%20Guides/Azure%20Test%20Guide.md#664-ensure-connection_throttleenable-is-set-to-on-for-postgresql-flexible-server) | Database 6.5 | Ensure 'connection_throttle.enable' Is Set to 'ON' for PostgreSQL Flexible Server |
| [6.7.2](Test%20Guides/Azure%20Test%20Guide.md#672-ensure-cosmos-db-firewall-rules-are-configured) | Database 3.6 | Ensure Cosmos DB Firewall Rules Are Configured |
| [6.11.1](Test%20Guides/Azure%20Test%20Guide.md#6111-ensure-that-azure-active-directory-admin-is-configured-for-sql-servers) | Database 9.5 | Ensure that Azure Active Directory Admin is Configured for SQL Servers |
| [6.13.1](Test%20Guides/Azure%20Test%20Guide.md#6131-ensure-server-parameter-log_checkpoints-is-set-to-on-for-postgresql-database-server) | Database 6.7 | Ensure Server Parameter 'log_checkpoints' is set to 'ON' for PostgreSQL Database Server |
| [6.13.2](Test%20Guides/Azure%20Test%20Guide.md#6132-ensure-server-parameter-log_connections-is-set-to-on-for-postgresql-database-server) | Database 6.9 | Ensure server parameter 'log_connections' is set to 'ON' for PostgreSQL Database Server |
| [6.13.3](Test%20Guides/Azure%20Test%20Guide.md#6133-ensure-server-parameter-log_disconnections-is-set-to-on-for-postgresql-database-server) | Database 6.8 | Ensure server parameter 'log_disconnections' is set to 'ON' for PostgreSQL Database Server |
| [6.14.1](Test%20Guides/Azure%20Test%20Guide.md#6141-ensure-server-parameter-log_retention_days-is-greater-than-3-days-for-postgresql-database-server) | Database 6.6 | Ensure Server Parameter 'log_retention_days' is greater than 3 days for PostgreSQL Database Server |
| [6.15.1](Test%20Guides/Azure%20Test%20Guide.md#6151-ensure-that-auditing-is-set-to-on) | Database 9.1 | Ensure that 'Auditing' is set to 'On' |
| [6.15.9](Test%20Guides/Azure%20Test%20Guide.md#6159-ensure-diagnostic-logging-is-enabled-for-cosmos-db) | Database 3.7 | Ensure Diagnostic Logging Is Enabled for Cosmos DB |
| [6.15.10](Test%20Guides/Azure%20Test%20Guide.md#61510-ensure-sql-database-audit-retention-is-greater-than-90-days) | Database 9.7 | Ensure SQL Database Audit Retention Is Greater Than 90 Days |
| [6.16.1](Test%20Guides/Azure%20Test%20Guide.md#6161-ensure-managed-identity-is-used-for-azure-cache-for-redis) | Database 2.5 | Ensure Managed Identity Is Used for Azure Cache for Redis |
| [6.16.2](Test%20Guides/Azure%20Test%20Guide.md#6162-ensure-access-keys-authentication-is-disabled-for-azure-cache-for-redis) | Database 2.9 | Ensure Access Keys Authentication Is Disabled for Azure Cache for Redis |
| [6.16.3](Test%20Guides/Azure%20Test%20Guide.md#6163-ensure-stable-update-channel-is-used-for-azure-cache-for-redis) | Database 2.10 | Ensure Stable Update Channel Is Used for Azure Cache for Redis |
| [6.16.4](Test%20Guides/Azure%20Test%20Guide.md#6164-ensure-managed-identities-are-configured-for-data-factory) | Database 4.2 | Ensure Managed Identities Are Configured for Data Factory |

(-) ADA acceptance criteria is less restrictive than the CIS acceptance criteria.

(+) ADA acceptance criteria is more restrictive than the CIS acceptance criteria.


# 3 Google
| Spec | CIS 5.0.1 | Description |
|---|---|----------|
| [1.2.7](Test%20Guides/Google%20Cloud%20Test%20Guide.md#127-ensure-that-all-gcp-cloud-functions-are-configured-to-use-a-current-not-deprecated-runtime) | Custom | Ensure that all GCP Cloud functions are configured to use a current (not deprecated) runtime |
| [1.3.4](Test%20Guides/Google%20Cloud%20Test%20Guide.md#134-ensure-block-project-wide-ssh-keys-is-enabled-for-vm-instances) | 4.3 | Ensure “Block Project-Wide SSH Keys” Is Enabled for VM Instances |
| [1.5.1](Test%20Guides/Google%20Cloud%20Test%20Guide.md#151-ensure-that-ip-forwarding-is-not-enabled-on-instances) | 4.6 | Ensure That IP Forwarding Is Not Enabled on Instances |
| [1.6.1](Test%20Guides/Google%20Cloud%20Test%20Guide.md#161-ensure-that-instances-are-not-configured-to-use-the-default-service-account) | 4.1 | Ensure That Instances Are Not Configured To Use the Default Service Account |
| [1.6.2](Test%20Guides/Google%20Cloud%20Test%20Guide.md#162-ensure-that-instances-are-not-configured-to-use-the-default-service-account-with-full-access-to-all-cloud-apis) | 4.2 | Ensure That Instances Are Not Configured To Use the Default Service Account With Full Access to All Cloud APIs |
| [1.7.1](Test%20Guides/Google%20Cloud%20Test%20Guide.md#171-ensure-enable-connecting-to-serial-ports-is-not-enabled-for-vm-instance) | 4.5 | Ensure ‘Enable Connecting to Serial Ports’ Is Not Enabled for VM Instance |
| [1.8.2](Test%20Guides/Google%20Cloud%20Test%20Guide.md#182-ensure-oslogin-is-enabled-for-a-project) | 4.4 | Ensure Oslogin Is Enabled for a Project |
| [2.3.5](Test%20Guides/Google%20Cloud%20Test%20Guide.md#235-ensure-essential-contacts-is-configured-for-organization) | 1.17 | Ensure Essential Contacts is Configured for Organization |
| [2.6.1](Test%20Guides/Google%20Cloud%20Test%20Guide.md#261-ensure-secrets-are-not-stored-in-cloud-functions-environment-variables-by-using-secret-manager) | 1.18 | Ensure Secrets are Not Stored in Cloud Functions Environment Variables by Using Secret Manager |
| [2.7.5](Test%20Guides/Google%20Cloud%20Test%20Guide.md#275-ensure-that-iam-users-are-not-assigned-the-service-account-user-or-service-account-token-creator-roles-at-project-level) | 1.7 | Ensure That IAM Users Are Not Assigned the Service Account User or Service Account Token Creator Roles at Project Level |
| [2.7.6](Test%20Guides/Google%20Cloud%20Test%20Guide.md#276-ensure-that-cloud-kms-cryptokeys-are-not-anonymously-or-publicly-accessible) | 1.10 | Ensure That Cloud KMS Cryptokeys Are Not Anonymously or Publicly Accessible |
| [2.7.9](Test%20Guides/Google%20Cloud%20Test%20Guide.md#279-ensure-kms-encryption-keys-are-rotated-within-a-period-of-90-days) | 1.11 | Ensure KMS Encryption Keys Are Rotated Within a Period of 90 Days |
| [2.8.6](Test%20Guides/Google%20Cloud%20Test%20Guide.md#286-ensure-that-there-are-only-gcp-managed-service-account-keys-for-each-service-account) | 1.5 | Ensure That There Are Only GCP-Managed Service Account Keys for Each Service Account |
| [2.10.3](Test%20Guides/Google%20Cloud%20Test%20Guide.md#2103-ensure-user-managedexternal-keys-for-service-accounts-are-rotated-every-90-days-or-fewer) | 1.8 | Ensure User-Managed/External Keys for Service Accounts Are Rotated Every 90 Days or Fewer |
| [2.11.5](Test%20Guides/Google%20Cloud%20Test%20Guide.md#2115-ensure-that-service-account-has-no-admin-privileges) | 1.6 | Ensure That Service Account Has No Admin Privileges |
| [2.11.26](Test%20Guides/Google%20Cloud%20Test%20Guide.md#21126-ensure-super-admin-email-address-is-not-tied-to-a-single-user) | 1.1.1 | Ensure Super Admin Email Address Is Not Tied To A Single User |
| [2.11.27](Test%20Guides/Google%20Cloud%20Test%20Guide.md#21127-ensure-super-admin-account-is-not-used-for-google-cloud-administration) | 1.1.2 | Ensure Super Admin Account Is Not Used For Google Cloud Administration |
| [2.12.1](Test%20Guides/Google%20Cloud%20Test%20Guide.md#2121-ensure-that-corporate-login-credentials-are-used) | 1.2 | Ensure that Corporate Login Credentials are Used |
| [2.14.7](Test%20Guides/Google%20Cloud%20Test%20Guide.md#2147-ensure-that-multi-factor-authentication-is-enabled-for-all-non-service-accounts) | 1.3 | Ensure that Multi-Factor Authentication is 'Enabled' for All Non-Service Accounts |
| [3.1.1](Test%20Guides/Google%20Cloud%20Test%20Guide.md#311-ensure-cloud-asset-inventory-is-enabled) | 2.14 | Ensure Cloud Asset Inventory Is Enabled |
| [3.9.10](Test%20Guides/Google%20Cloud%20Test%20Guide.md#3910-ensure-that-cloud-audit-logging-is-configured-properly) | 2.1 | Ensure That Cloud Audit Logging Is Configured Properly |
| [3.9.11](Test%20Guides/Google%20Cloud%20Test%20Guide.md#3911-ensure-that-cloud-dns-logging-is-enabled-for-all-vpc-networks) | 2.13 | Ensure That Cloud DNS Logging Is Enabled for All VPC Networks |
| [3.10.2](Test%20Guides/Google%20Cloud%20Test%20Guide.md#3102-ensure-log-metric-filter-and-alerts-exist-for-project-ownership-assignmentschanges) | 2.5 | Ensure Log Metric Filter and Alerts Exist for Project Ownership Assignments/Changes |
| [3.10.3](Test%20Guides/Google%20Cloud%20Test%20Guide.md#3103-ensure-that-the-log-metric-filter-and-alerts-exist-for-audit-configuration-changes) | 2.6 | Ensure That the Log Metric Filter and Alerts Exist for Audit Configuration Changes |
| [3.10.4](Test%20Guides/Google%20Cloud%20Test%20Guide.md#3104-ensure-that-the-log-metric-filter-and-alerts-exist-for-custom-role-changes) | 2.7 | Ensure That the Log Metric Filter and Alerts Exist for Custom Role Changes |
| [3.10.5](Test%20Guides/Google%20Cloud%20Test%20Guide.md#3105-ensure-that-audit-logs-are-retained-for-a-minimum-of-90-days) | Custom | Ensure That Audit Logs are retained for a Minimum of 90 Days |
| [3.10.13](Test%20Guides/Google%20Cloud%20Test%20Guide.md#31013-ensure-google-workspacecloud-identity-data-sharing-with-google-cloud-is-enabled-for-admin-audit-logging) | 2.2 | Ensure Google Workspace/Cloud Identity Data Sharing with Google Cloud is Enabled for Admin Audit Logging |
| [3.10.14](Test%20Guides/Google%20Cloud%20Test%20Guide.md#31014-ensure-that-sinks-are-configured-for-all-log-entries) | 2.3 | Ensure That Sinks Are Configured for All Log Entries |
| [4.1.1](Test%20Guides/Google%20Cloud%20Test%20Guide.md#411-ensure-no-https-or-ssl-proxy-load-balancers-permit-ssl-policies-with-weak-cipher-suites) | 3.11 | Ensure No HTTPS or SSL Proxy Load Balancers Permit SSL Policies With Weak Cipher Suites |
| [4.2.1](Test%20Guides/Google%20Cloud%20Test%20Guide.md#421-ensure-legacy-networks-do-not-exist-for-older-projects) | 3.2 | Ensure Legacy Networks Do Not Exist for Older Projects |
| [4.2.2](Test%20Guides/Google%20Cloud%20Test%20Guide.md#422-ensure-that-dnssec-is-enabled-for-cloud-dns) | 3.3 | Ensure That DNSSEC Is Enabled for Cloud DNS |
| [4.2.3](Test%20Guides/Google%20Cloud%20Test%20Guide.md#423-ensure-that-rsasha1-is-not-used-for-the-key-signing-key-in-cloud-dns-dnssec) | 3.4 | Ensure That RSASHA1 Is Not Used for the Key-Signing Key in Cloud DNS DNSSEC |
| [4.2.4](Test%20Guides/Google%20Cloud%20Test%20Guide.md#424-ensure-that-rsasha1-is-not-used-for-the-zone-signing-key-in-cloud-dns-dnssec) | 3.5 | Ensure That RSASHA1 Is Not Used for the Zone-Signing Key in Cloud DNS DNSSEC |
| [5.5.3](Test%20Guides/Google%20Cloud%20Test%20Guide.md#553-ensure-that-cloud-storage-bucket-is-not-anonymously-or-publicly-accessible) | 5.1 | Ensure That Cloud Storage Bucket Is Not Anonymously or Publicly Accessible |
| [5.5.4](Test%20Guides/Google%20Cloud%20Test%20Guide.md#554-ensure-that-bigquery-datasets-are-not-anonymously-or-publicly-accessible) | 7.1 | Ensure That BigQuery Datasets Are Not Anonymously or Publicly Accessible |
| [6.1.1](Test%20Guides/Google%20Cloud%20Test%20Guide.md#611-ensure-that-the-local_infile-database-flag-for-a-cloud-sql-mysql-instance-is-set-to-off) | 6.1.3 | Ensure That the ‘Local_infile’ Database Flag for a Cloud SQL MySQL Instance Is Set to ‘Off’ |
| [6.2.1](Test%20Guides/Google%20Cloud%20Test%20Guide.md#621-ensure-external-scripts-enabled-database-flag-for-cloud-sql-sql-server-instance-is-set-to-off) | 6.3.1 | Ensure 'external scripts enabled' database flag for Cloud SQL SQL Server instance is set to 'off' |
| [6.3.4](Test%20Guides/Google%20Cloud%20Test%20Guide.md#634-ensure-that-the-cloud-sql-database-instance-requires-all-incoming-connections-to-use-ssl) | 6.4 | Ensure That the Cloud SQL Database Instance Requires All Incoming Connections To Use SSL |
| [6.5.3](Test%20Guides/Google%20Cloud%20Test%20Guide.md#653-ensure-that-cloud-sql-database-instances-do-not-implicitly-whitelist-all-public-ip-addresses) | 6.5 | Ensure That Cloud SQL Database Instances Do Not Implicitly Whitelist All Public IP Addresses |
| [6.5.4](Test%20Guides/Google%20Cloud%20Test%20Guide.md#654-ensure-skip_show_database-database-flag-for-cloud-sql-mysql-instance-is-set-to-on) | 6.1.2 | Ensure ‘Skip_show_database’ Database Flag for Cloud SQL MySQL Instance Is Set to ‘On’ |
| [6.5.5](Test%20Guides/Google%20Cloud%20Test%20Guide.md#655-ensure-that-the-cross-db-ownership-chaining-database-flag-for-cloud-sql-sql-server-instance-is-set-to-off) | 6.3.2 | Ensure that the 'cross db ownership chaining' database flag for Cloud SQL SQL Server instance is set to 'off' |
| [6.5.6](Test%20Guides/Google%20Cloud%20Test%20Guide.md#656-ensure-that-the-contained-database-authentication-database-flag-for-cloud-sql-on-the-sql-server-instance-is-set-to-off) | 6.3.7 | Ensure that the 'contained database authentication' database flag for Cloud SQL on the SQL Server instance is set to 'off' |
| [6.6.1](Test%20Guides/Google%20Cloud%20Test%20Guide.md#661-ensure-user-options-database-flag-for-cloud-sql-sql-server-instance-is-not-configured) | 6.3.4 | Ensure 'user options' database flag for Cloud SQL SQL Server instance is not configured |
| [6.6.2](Test%20Guides/Google%20Cloud%20Test%20Guide.md#662-ensure-3625-trace-flag-database-flag-for-all-cloud-sql-server-instances-is-set-to-on) | 6.3.6 | Ensure '3625 (trace flag)' database flag for all Cloud SQL Server instances is set to 'on' |
| [6.6.3](Test%20Guides/Google%20Cloud%20Test%20Guide.md#663-ensure-user-connections-database-flag-for-cloud-sql-sql-server-instance-is-set-to-a-non-limiting-value) | 6.3.3 | Ensure 'User Connections' Database Flag for Cloud SQL SQL Server Instance Is Set to a Non-limiting Value |
| [6.6.5](Test%20Guides/Google%20Cloud%20Test%20Guide.md#665-ensure-cloud-sql-database-instances-have-deletion-protection-enabled) | 6.9 | Ensure Cloud SQL Database Instances Have Deletion Protection Enabled |
| [6.9.1](Test%20Guides/Google%20Cloud%20Test%20Guide.md#691-ensure-that-a-mysql-database-instance-does-not-allow-anyone-to-connect-with-administrative-privileges) | 6.1.1 | Ensure That a MySQL Database Instance Does Not Allow Anyone To Connect With Administrative Privileges |
| [6.10.1](Test%20Guides/Google%20Cloud%20Test%20Guide.md#6101-ensure-remote-access-database-flag-for-cloud-sql-sql-server-instance-is-set-to-off) | 6.3.5 | Ensure 'remote access' database flag for Cloud SQL SQL Server instance is set to 'off' |
| [6.11.2](Test%20Guides/Google%20Cloud%20Test%20Guide.md#6112-ensure-cloud-sql-database-instances-have-iam-database-authentication-enabled) | 6.6 | Ensure Cloud SQL Database Instances Have IAM Database Authentication Enabled |
| [6.12.2](Test%20Guides/Google%20Cloud%20Test%20Guide.md#6122-ensure-that-cloud-sql-database-instances-are-configured-with-automated-backups) | 6.8 | Ensure That Cloud SQL Database Instances Are Configured With Automated Backups |
| [6.15.2](Test%20Guides/Google%20Cloud%20Test%20Guide.md#6152-ensure-that-the-log_connections-database-flag-for-cloud-sql-postgresql-instance-is-set-to-on) | 6.2.2 | Ensure That the ‘Log_connections’ Database Flag for Cloud SQL PostgreSQL Instance Is Set to ‘On’ |
| [6.15.3](Test%20Guides/Google%20Cloud%20Test%20Guide.md#6153-ensure-that-the-log_disconnections-database-flag-for-cloud-sql-postgresql-instance-is-set-to-on) | 6.2.3 | Ensure That the ‘Log_disconnections’ Database Flag for Cloud SQL PostgreSQL Instance Is Set to ‘On’ |
| [6.15.4](Test%20Guides/Google%20Cloud%20Test%20Guide.md#6154-ensure-that-the-log_min_messages-flag-for-a-cloud-sql-postgresql-instance-is-set-at-minimum-to-warning) | 6.2.5 | Ensure that the ‘Log_min_messages’ Flag for a Cloud SQL PostgreSQL Instance is set at minimum to 'Warning' |
| [6.15.5](Test%20Guides/Google%20Cloud%20Test%20Guide.md#6155-ensure-log_min_error_statement-database-flag-for-cloud-sql-postgresql-instance-is-set-to-error-or-stricter) | 6.2.6 | Ensure ‘Log_min_error_statement’ Database Flag for Cloud SQL PostgreSQL Instance Is Set to ‘Error’ or Stricter |
| [6.15.6](Test%20Guides/Google%20Cloud%20Test%20Guide.md#6156-ensure-that-the-log_min_duration_statement-database-flag-for-cloud-sql-postgresql-instance-is-set-to--1-disabled) | 6.2.7 | Ensure That the ‘Log_min_duration_statement’ Database Flag for Cloud SQL PostgreSQL Instance Is Set to ‘-1′ (Disabled) |
| [6.15.7](Test%20Guides/Google%20Cloud%20Test%20Guide.md#6157-ensure-that-cloudsqlenable_pgaudit-database-flag-for-each-cloud-sql-postgresql-instance-is-set-to-on-for-centralized-logging) | 6.2.8 | Ensure That 'cloudsql.enable_pgaudit' Database Flag for each Cloud Sql Postgresql Instance Is Set to 'on' For Centralized Logging |

(-) ADA acceptance criteria is less restrictive than the CIS acceptance criteria.

(+) ADA acceptance criteria is more restrictive than the CIS acceptance criteria.


# 4 OCI
| Spec | CIS 3.1.2 | Description |
|---|---|----------|
| [1.3.18](Test%20Guides/OCI%20Test%20Guide.md#1318-ensure-in-transit-encryption-is-enabled-on-compute-instance) | 3.3 | Ensure In-transit Encryption is enabled on Compute Instance |
| [1.7.2](Test%20Guides/OCI%20Test%20Guide.md#172-ensure-compute-instance-legacy-metadata-service-endpoint-is-disabled) | 3.1 | Ensure Compute Instance Legacy Metadata service endpoint is disabled |
| [2.3.6](Test%20Guides/OCI%20Test%20Guide.md#236-ensure-all-oci-iam-local-user-accounts-have-a-valid-and-current-email-address) | 1.13 | Ensure all OCI IAM local user accounts have a valid and current email address |
| [2.7.10](Test%20Guides/OCI%20Test%20Guide.md#2710-ensure-instance-principal-authentication-is-used-for-oci-instances-oci-cloud-databases-and-oci-functions-to-access-oci-resources) | 1.14 | Ensure Instance Principal authentication is used for OCI instances, OCI Cloud Databases and OCI Functions to access OCI resources |
| [2.7.11](Test%20Guides/OCI%20Test%20Guide.md#2711-create-at-least-one-compartment-in-your-tenancy-to-store-cloud-resources) | 6.1 | Create at least one compartment in your tenancy to store cloud resources |
| [2.7.12](Test%20Guides/OCI%20Test%20Guide.md#2712-ensure-no-resources-are-created-in-the-root-compartment) | 6.2 | Ensure no resources are created in the root compartment |
| [2.7.13](Test%20Guides/OCI%20Test%20Guide.md#2713-ensure-customer-created-customer-managed-key-cmk-is-rotated-at-least-annually) | 4.16 | Ensure customer created Customer Managed Key (CMK) is rotated at least annually |
| [2.8.13](Test%20Guides/OCI%20Test%20Guide.md#2813-ensure-iam-password-policy-requires-minimum-length-of-14-or-greater) | 1.4 | Ensure IAM password policy requires minimum length of 14 or greater |
| [2.8.14](Test%20Guides/OCI%20Test%20Guide.md#2814-ensure-iam-password-policy-expires-passwords-within-365-days) | 1.5 | Ensure IAM password policy expires passwords within 365 days |
| [2.8.15](Test%20Guides/OCI%20Test%20Guide.md#2815-ensure-user-api-keys-rotate-within-90-days) | 1.8 | Ensure user API keys rotate within 90 days |
| [2.8.16](Test%20Guides/OCI%20Test%20Guide.md#2816-ensure-user-customer-secret-keys-rotate-every-90-days) | 1.9 | Ensure user customer secret keys rotate every 90 days |
| [2.8.17](Test%20Guides/OCI%20Test%20Guide.md#2817-ensure-user-auth-tokens-rotate-within-90-days-or-less) | 1.10 | Ensure user auth tokens rotate within 90 days or less |
| [2.8.18](Test%20Guides/OCI%20Test%20Guide.md#2818-ensure-user-iam-database-passwords-rotate-within-90-days) | 1.11 | Ensure user IAM Database Passwords rotate within 90 days |
| [2.8.19](Test%20Guides/OCI%20Test%20Guide.md#2819-ensure-there-is-only-one-active-api-key-for-any-single-oci-iam-user) | 1.17 | Ensure there is only one active API Key for any single OCI IAM user |
| [2.9.3](Test%20Guides/OCI%20Test%20Guide.md#293-ensure-iam-password-policy-prevents-password-reuse) | 1.6 | Ensure IAM password policy prevents password reuse |
| [2.10.6](Test%20Guides/OCI%20Test%20Guide.md#2106-ensure-oci-iam-credentials-unused-for-45-days-or-more-are-disabled) | 1.16 | Ensure OCI IAM credentials unused for 45 days or more are disabled |
| [2.11.11](Test%20Guides/OCI%20Test%20Guide.md#21111-ensure-api-keys-are-not-created-for-tenancy-administrator-users) | 1.12 | Ensure API keys are not created for tenancy administrator users |
| [2.14.11](Test%20Guides/OCI%20Test%20Guide.md#21411-ensure-mfa-is-enabled-for-all-users-with-a-console-password) | 1.7 | Ensure MFA is enabled for all users with a console password |
| [2.18.3](Test%20Guides/OCI%20Test%20Guide.md#2183-ensure-service-level-admins-are-created-to-manage-resources-of-particular-service) | 1.1 | Ensure service level admins are created to manage resources of particular service |
| [2.18.4](Test%20Guides/OCI%20Test%20Guide.md#2184-ensure-permissions-on-all-resources-are-given-only-to-the-tenancy-administrator-group) | 1.2 | Ensure permissions on all resources are given only to the tenancy administrator group |
| [2.18.5](Test%20Guides/OCI%20Test%20Guide.md#2185-ensure-iam-administrators-cannot-update-tenancy-administrators-group) | 1.3 | Ensure IAM administrators cannot update tenancy Administrators group |
| [3.1.2](Test%20Guides/OCI%20Test%20Guide.md#312-ensure-default-tags-are-used-on-resources) | 4.1 | Ensure default tags are used on resources |
| [3.2.3](Test%20Guides/OCI%20Test%20Guide.md#323-ensure-cloud-guard-is-enabled-in-the-root-compartment-of-the-tenancy) | 4.14 | Ensure Cloud Guard is enabled in the root compartment of the tenancy |
| [3.9.14](Test%20Guides/OCI%20Test%20Guide.md#3914-create-at-least-one-notification-topic-and-subscription-to-receive-monitoring-alerts) | 4.2 | Create at least one notification topic and subscription to receive monitoring alerts |
| [3.9.15](Test%20Guides/OCI%20Test%20Guide.md#3915-ensure-a-notification-is-configured-for-identity-provider-changes) | 4.3 | Ensure a notification is configured for Identity Provider changes |
| [3.9.16](Test%20Guides/OCI%20Test%20Guide.md#3916-ensure-a-notification-is-configured-for-idp-group-mapping-changes) | 4.4 | Ensure a notification is configured for IdP group mapping changes |
| [3.9.17](Test%20Guides/OCI%20Test%20Guide.md#3917-ensure-a-notification-is-configured-for-iam-group-changes) | 4.5 | Ensure a notification is configured for IAM group changes |
| [3.9.18](Test%20Guides/OCI%20Test%20Guide.md#3918-ensure-a-notification-is-configured-for-iam-policy-changes) | 4.6 | Ensure a notification is configured for IAM policy changes |
| [3.9.19](Test%20Guides/OCI%20Test%20Guide.md#3919-ensure-a-notification-is-configured-for-user-changes) | 4.7 | Ensure a notification is configured for user changes |
| [3.9.20](Test%20Guides/OCI%20Test%20Guide.md#3920-ensure-a-notification-is-configured-for-vcn-changes) | 4.8 | Ensure a notification is configured for VCN changes |
| [3.9.21](Test%20Guides/OCI%20Test%20Guide.md#3921-ensure-a-notification-is-configured-for-changes-to-route-tables) | 4.9 | Ensure a notification is configured for changes to route tables |
| [3.9.22](Test%20Guides/OCI%20Test%20Guide.md#3922-ensure-a-notification-is-configured-for-security-list-changes) | 4.10 | Ensure a notification is configured for security list changes |
| [3.9.23](Test%20Guides/OCI%20Test%20Guide.md#3923-ensure-a-notification-is-configured-for-network-security-group-changes) | 4.11 | Ensure a notification is configured for network security group changes |
| [3.9.24](Test%20Guides/OCI%20Test%20Guide.md#3924-ensure-a-notification-is-configured-for-changes-to-network-gateways) | 4.12 | Ensure a notification is configured for changes to network gateways |
| [3.9.25](Test%20Guides/OCI%20Test%20Guide.md#3925-ensure-a-notification-is-configured-for-oracle-cloud-guard-problems-detected) | 4.15 | Ensure a notification is configured for Oracle Cloud Guard problems detected |
| [3.9.26](Test%20Guides/OCI%20Test%20Guide.md#3926-ensure-a-notification-is-configured-for-local-oci-user-authentication) | 4.18 | Ensure a notification is configured for Local OCI User Authentication |
| [4.2.7](Test%20Guides/OCI%20Test%20Guide.md#427-ensure-oracle-integration-cloud-oic-access-is-restricted-to-allowed-sources) | 2.6 | Ensure Oracle Integration Cloud (OIC) access is restricted to allowed sources |
| [4.2.8](Test%20Guides/OCI%20Test%20Guide.md#428-ensure-oracle-analytics-cloud-oac-access-is-restricted-to-allowed-sources-or-deployed-within-a-virtual-cloud-network) | 2.7 | Ensure Oracle Analytics Cloud (OAC) access is restricted to allowed sources or deployed within a Virtual Cloud Network |
| [4.3.14](Test%20Guides/OCI%20Test%20Guide.md#4314-ensure-no-security-lists-allow-ingress-from-00000-to-port-22) | 2.1 | Ensure no security lists allow ingress from 0.0.0.0/0 to port 22 |
| [4.3.15](Test%20Guides/OCI%20Test%20Guide.md#4315-ensure-no-security-lists-allow-ingress-from-00000-to-port-3389) | 2.2 | Ensure no security lists allow ingress from 0.0.0.0/0 to port 3389 |
| [4.3.16](Test%20Guides/OCI%20Test%20Guide.md#4316-ensure-no-network-security-groups-allow-ingress-from-00000-to-port-22) | 2.3 | Ensure no network security groups allow ingress from 0.0.0.0/0 to port 22 |
| [4.3.17](Test%20Guides/OCI%20Test%20Guide.md#4317-ensure-no-network-security-groups-allow-ingress-from-00000-to-port-3389) | 2.4 | Ensure no network security groups allow ingress from 0.0.0.0/0 to port 3389 |
| [4.3.18](Test%20Guides/OCI%20Test%20Guide.md#4318-ensure-the-default-security-list-of-every-vcn-restricts-all-traffic-except-icmp-within-vcn) | 2.5 | Ensure the default security list of every VCN restricts all traffic except ICMP within VCN |
| [5.5.7](Test%20Guides/OCI%20Test%20Guide.md#557-ensure-no-object-storage-buckets-are-publicly-visible) | 5.1.1 | Ensure no Object Storage buckets are publicly visible |
| [6.7.3](Test%20Guides/OCI%20Test%20Guide.md#673-ensure-oracle-autonomous-shared-databases-adb-access-is-restricted-to-allowed-sources-or-deployed-within-a-virtual-cloud-network) | 2.8 | Ensure Oracle Autonomous Shared Databases (ADB) access is restricted to allowed sources or deployed within a Virtual Cloud Network |


# 5 IBM Cloud
| Spec | CIS 2.0.0 | Description |
|---|---|----------|
| [2.2.2](Test%20Guides/IBM%20Cloud%20Test%20Guide.md#222-ensure-a-support-access-group-has-been-created-to-manage-incidents-with-ibm-support) | 1.15 | Ensure a support access group has been created to manage incidents with IBM Support |
| [2.3.7](Test%20Guides/IBM%20Cloud%20Test%20Guide.md#237-ensure-contact-email-is-valid) | 1.9 | Ensure contact email is valid |
| [2.3.8](Test%20Guides/IBM%20Cloud%20Test%20Guide.md#238-ensure-contact-phone-number-is-valid) | 1.10 | Ensure contact phone number is valid |
| [2.7.14](Test%20Guides/IBM%20Cloud%20Test%20Guide.md#2714-ensure-no-owner-account-api-key-exists) | 1.5 | Ensure no owner account API key exists |
| [2.7.15](Test%20Guides/IBM%20Cloud%20Test%20Guide.md#2715-ensure-trusted-profiles-are-used-in-place-of-serviceids-wherever-feasible) | 1.11 | Ensure Trusted Profiles are used in place of ServiceIDs wherever feasible |
| [2.7.16](Test%20Guides/IBM%20Cloud%20Test%20Guide.md#2716-ensure-context-based-restrictions-are-implemented-to-enforce-secure-conditional-access-to-critical-resources-based-on-network-location-ip-range-or-identity-attributes) | 1.12 | Ensure Context-Based Restrictions are implemented to enforce secure, conditional access to critical resources based on network location, IP range, or identity attributes |
| [2.7.17](Test%20Guides/IBM%20Cloud%20Test%20Guide.md#2717-ensure-limitations-on-external-identity-interactions-are-enabled) | 1.13 | Ensure limitations on External Identity Interactions are Enabled |
| [2.7.18](Test%20Guides/IBM%20Cloud%20Test%20Guide.md#2718-ensure-access-settings-to-secrets-follow-least-privilege-rule-and-allow-access-for-a-limited-time-to-applications-and-non-administrative-users-as-needed) | 8.2.2 | Ensure access settings to secrets follow least privilege rule and allow access for a limited time to applications and non-administrative users as needed |
| [2.8.20](Test%20Guides/IBM%20Cloud%20Test%20Guide.md#2820-ensure-api-keys-are-rotated-every-90-days) | 1.3 | Ensure API keys are rotated every 90 days |
| [2.10.7](Test%20Guides/IBM%20Cloud%20Test%20Guide.md#2107-ensure-api-keys-unused-for-180-days-are-detected-and-optionally-disabled) | 1.2 | Ensure API keys unused for 180 days are detected and optionally disabled |
| [2.10.8](Test%20Guides/IBM%20Cloud%20Test%20Guide.md#2108-ensure-inactive-user-accounts-are-suspended) | 1.19 | Ensure Inactive User Accounts are Suspended |
| [2.11.12](Test%20Guides/IBM%20Cloud%20Test%20Guide.md#21112-monitor-account-owner-for-frequent-unexpected-or-unauthorized-logins) | 1.1 | Monitor account owner for frequent, unexpected, or unauthorized logins |
| [2.11.13](Test%20Guides/IBM%20Cloud%20Test%20Guide.md#21113-restrict-user-api-key-creation-and-service-id-creation-in-the-account-via-iam-roles) | 1.4 | Restrict user API key creation and service ID creation in the account via IAM roles |
| [2.11.14](Test%20Guides/IBM%20Cloud%20Test%20Guide.md#21114-ensure-minimal-number-of-users-are-granted-administrative-privileges) | 1.16 | Ensure Minimal Number of Users are Granted Administrative Privileges |
| [2.11.15](Test%20Guides/IBM%20Cloud%20Test%20Guide.md#21115-ensure-minimal-number-of-service-ids-are-granted-administrative-privileges) | 1.17 | Ensure Minimal Number of Service IDs are Granted Administrative Privileges |
| [2.11.16](Test%20Guides/IBM%20Cloud%20Test%20Guide.md#21116-ensure-the-account-owner-can-login-only-from-a-list-of-authorized-countriesip-ranges) | 3.5 | Ensure the account owner can login only from a list of authorized countries/IP ranges |
| [2.15.3](Test%20Guides/IBM%20Cloud%20Test%20Guide.md#2153-ensure-multi-factor-authentication-mfa-is-enabled-for-all-users-in-account) | 1.6 | Ensure multi-factor authentication (MFA) is enabled for all users in account |
| [2.16.2](Test%20Guides/IBM%20Cloud%20Test%20Guide.md#2162-ensure-multi-factor-authentication-mfa-is-enabled-for-the-account-owner-and-all-administrative-users) | 1.7 | Ensure multi-factor authentication (MFA) is enabled for the account owner and all administrative users |
| [2.16.3](Test%20Guides/IBM%20Cloud%20Test%20Guide.md#2163-ensure-multi-factor-authentication-mfa-is-enabled-at-the-account-level) | 1.8 | Ensure multi-factor authentication (MFA) is enabled at the account level |
| [2.18.6](Test%20Guides/IBM%20Cloud%20Test%20Guide.md#2186-ensure-iam-users-with-the-same-level-of-access-are-members-of-access-groups-and-iam-policies-are-assigned-only-to-access-groups-or-trusted-profiles) | 1.14 | Ensure IAM users with the same level of access are members of access groups and IAM policies are assigned only to access groups or Trusted Profiles |
| [2.18.7](Test%20Guides/IBM%20Cloud%20Test%20Guide.md#2187-ensure-iam-does-not-allow-public-access-to-cloud-services) | 1.18 | Ensure IAM Does Not Allow Public Access to Cloud Services |
| [3.6.2](Test%20Guides/IBM%20Cloud%20Test%20Guide.md#362-ensure-activity-tracker-data-is-encrypted-at-rest) | 3.6 | Ensure Activity Tracker data is encrypted at rest |
| [3.9.27](Test%20Guides/IBM%20Cloud%20Test%20Guide.md#3927-ensure-that-events-are-collected-and-processed-to-identify-anomalies-or-abnormal-events) | 3.3 | Ensure that events are collected and processed to identify anomalies or abnormal events |
| [3.10.9](Test%20Guides/IBM%20Cloud%20Test%20Guide.md#3109-enable-audit-logging-for-ibm-cloud-identity-and-access-management) | 1.20 | Enable audit logging for IBM Cloud Identity and Access Management |
| [3.10.10](Test%20Guides/IBM%20Cloud%20Test%20Guide.md#31010-ensure-auditing-is-configured-in-the-ibm-cloud-account) | 3.1 | Ensure auditing is configured in the IBM Cloud account |
| [4.1.2](Test%20Guides/IBM%20Cloud%20Test%20Guide.md#412-enable-tls-12-at-minimum-for-all-inbound-traffic-on-ibm-cloud-internet-services-proxy) | 6.1.1 | Enable TLS 1.2 at minimum for all inbound traffic on IBM Cloud Internet Services Proxy |
| [4.1.3](Test%20Guides/IBM%20Cloud%20Test%20Guide.md#413-ensure-certificates-imported-into-or-generated-through-ibm-cloud-secrets-manager-are-automatically-renewed-before-expiration) | 8.2.1 | Ensure certificates imported into or generated through IBM Cloud Secrets Manager are automatically renewed before expiration |
| [4.2.9](Test%20Guides/IBM%20Cloud%20Test%20Guide.md#429-ensure-web-application-firewall-is-enabled-in-ibm-cloud-internet-services-cis) | 6.1.2 | Ensure Web application firewall is ENABLED in IBM Cloud Internet Services (CIS) |
| [4.2.10](Test%20Guides/IBM%20Cloud%20Test%20Guide.md#4210-ensure-ddos-protection-is-active-on-ibm-cloud-internet-services) | 6.1.3 | Ensure DDoS protection is Active on IBM Cloud Internet Services |
| [4.3.19](Test%20Guides/IBM%20Cloud%20Test%20Guide.md#4319-ensure-no-vpc-access-control-lists-allow-ingress-from-00000-to-port-22) | 6.2.1 | Ensure no VPC access control lists allow ingress from 0.0.0.0/0 to port 22 |
| [4.3.20](Test%20Guides/IBM%20Cloud%20Test%20Guide.md#4320-ensure-the-default-security-group-of-every-vpc-restricts-all-traffic) | 6.2.2 | Ensure the default security group of every VPC restricts all traffic |
| [4.3.21](Test%20Guides/IBM%20Cloud%20Test%20Guide.md#4321-ensure-no-vpc-security-groups-allow-ingress-from-00000-to-port-3389) | 6.2.3 | Ensure no VPC security groups allow ingress from 0.0.0.0/0 to port 3389 |
| [4.3.22](Test%20Guides/IBM%20Cloud%20Test%20Guide.md#4322-ensure-no-vpc-security-groups-allow-ingress-from-00000-to-port-22) | 6.2.4 | Ensure no VPC security groups allow ingress from 0.0.0.0/0 to port 22 |
| [4.3.23](Test%20Guides/IBM%20Cloud%20Test%20Guide.md#4323-ensure-no-vpc-access-control-lists-allow-ingress-from-00000-to-port-3389) | 6.2.5 | Ensure no VPC access control lists allow ingress from 0.0.0.0/0 to port 3389 |
| [4.3.24](Test%20Guides/IBM%20Cloud%20Test%20Guide.md#4324-ensure-the-default-network-security-group-of-every-workspace-restricts-all-traffic) | 9.1 | Ensure the Default Network Security Group of Every Workspace Restricts All Traffic |
| [4.3.25](Test%20Guides/IBM%20Cloud%20Test%20Guide.md#4325-ensure-no-workspace-security-groups-allow-ingress-from-00000-to-port-3389) | 9.2 | Ensure no workspace security groups allow ingress from 0.0.0.0/0 to port 3389 |
| [4.3.26](Test%20Guides/IBM%20Cloud%20Test%20Guide.md#4326-ensure-no-workspace-network-security-groups-allow-ingress-from-00000-to-port-22) | 9.3 | Ensure no workspace network security groups allow ingress from 0.0.0.0/0 to port 22 |
| [4.3.27](Test%20Guides/IBM%20Cloud%20Test%20Guide.md#4327-ensure-no-workspace-network-security-groups-allow-inbound-traffic-from-the-internet-from-00000-to-any-infrastructure-ports) | 9.4 | Ensure no workspace network security groups allow inbound traffic from the Internet from 0.0.0.0/0 to any infrastructure ports |
| [4.3.28](Test%20Guides/IBM%20Cloud%20Test%20Guide.md#4328-ensure-no-workspace-network-security-groups-allow-inbound-traffic-from-the-internet-from-00000-to-any-administrative-ports) | 9.5 | Ensure no workspace network security groups allow inbound traffic from the Internet from 0.0.0.0/0 to any administrative ports |
| [4.3.29](Test%20Guides/IBM%20Cloud%20Test%20Guide.md#4329-ensure-no-workspace-network-security-groups-allow-inbound-traffic-from-the-internet-from-00000-to-any-fileshare-port) | 9.6 | Ensure no workspace network security groups allow inbound traffic from the Internet from 0.0.0.0/0 to any fileshare port |
| [4.3.30](Test%20Guides/IBM%20Cloud%20Test%20Guide.md#4330-ensure-no-workspace-network-security-groups-allow-inbound-traffic-from-the-internet-allowing-access-from-00000-to-telnet-port-23-or-rsh-port-514) | 9.7 | Ensure no workspace network security groups allow inbound traffic from the Internet allowing access from 0.0.0.0/0 to telnet port (23) or RSH port (514) |
| [5.1.6](Test%20Guides/IBM%20Cloud%20Test%20Guide.md#516-ensure-keys-in-the-ibm-cloud-key-protect-service-are-configured-for-high-availability) | 8.1.1.2 | Ensure Keys in the IBM Cloud Key Protect Service are configured for high availability |
| [5.4.3](Test%20Guides/IBM%20Cloud%20Test%20Guide.md#543-ensure-ibm-cloud-file-storage-for-virtual-private-cloud-is-encrypted-with-provider-managed-keys) | 2.2.2.1 | Ensure IBM Cloud File Storage for Virtual Private Cloud is encrypted with provider managed keys |
| [5.4.4](Test%20Guides/IBM%20Cloud%20Test%20Guide.md#544-ensure-all-data-stores-are-encrypted-in-the-ibm-cloud) | 8.1.1.3 | Ensure all data stores are encrypted in the IBM Cloud |
| [5.5.8](Test%20Guides/IBM%20Cloud%20Test%20Guide.md#558-ensure-network-access-for-cloud-object-storage-is-set-to-be-exposed-only-on-private-end-points) | 2.1.3 | Ensure network access for Cloud Object Storage is set to be exposed only on Private end-points |
| [5.5.9](Test%20Guides/IBM%20Cloud%20Test%20Guide.md#559-ensure-cloud-object-storage-bucket-access-is-restricted-by-using-iam-and-s3-access-control) | 2.1.4 | Ensure Cloud Object Storage bucket access is restricted by using IAM and S3 access control |
| [5.5.10](Test%20Guides/IBM%20Cloud%20Test%20Guide.md#5510-ensure-public-anonymous-access-to-ibm-cloud-object-storage-buckets-is-disabled) | 2.1.5 | Ensure Public (anonymous) Access to IBM Cloud Object Storage buckets is Disabled |
| [6.4.3](Test%20Guides/IBM%20Cloud%20Test%20Guide.md#643-ensure-ibm-cloud-databases-disk-encryption-is-enabled-with-customer-managed-keys) | 4.1 | Ensure IBM Cloud Databases disk encryption is enabled with customer managed keys |
| [6.5.8](Test%20Guides/IBM%20Cloud%20Test%20Guide.md#658-ensure-network-access-to-ibm-cloud-databases-service-is-set-to-be-exposed-on-private-end-points-only) | 4.2 | Ensure network access to IBM Cloud Databases service is set to be exposed on "Private end points only" |
| [6.7.4](Test%20Guides/IBM%20Cloud%20Test%20Guide.md#674-ensure-incoming-connections-are-limited-to-allowed-sources) | 4.3 | Ensure incoming connections are limited to allowed sources |


# 6 Alibaba Cloud
| Spec | CIS 2.0.1 | Description |
|---|---|----------|
| [1.4.6](Test%20Guides/Alibaba%20Cloud%20Test%20Guide.md#146-ensure-that-unattached-disks-are-encrypted) | 4.1 | Ensure that 'Unattached disks' are encrypted |
| [1.4.7](Test%20Guides/Alibaba%20Cloud%20Test%20Guide.md#147-ensure-that-virtual-machines-disk-are-encrypted) | 4.2 | Ensure that 'Virtual Machine's disk' are encrypted |
| [2.7.19](Test%20Guides/Alibaba%20Cloud%20Test%20Guide.md#2719-ensure-no-root-account-access-key-exists) | 1.2 | Ensure no root account access key exists |
| [2.7.20](Test%20Guides/Alibaba%20Cloud%20Test%20Guide.md#2720-ensure-ram-policies-that-allow-full--administrative-privileges-are-not-created) | 1.15 | Ensure RAM policies that allow full "*:*" administrative privileges are not created |
| [2.8.21](Test%20Guides/Alibaba%20Cloud%20Test%20Guide.md#2821-ensure-access-keys-are-rotated-every-90-days-or-less) | 1.6 | Ensure access keys are rotated every 90 days or less |
| [2.8.22](Test%20Guides/Alibaba%20Cloud%20Test%20Guide.md#2822-ensure-ram-password-policy-requires-at-least-one-uppercase-letter) | 1.7 | Ensure RAM password policy requires at least one uppercase letter |
| [2.8.23](Test%20Guides/Alibaba%20Cloud%20Test%20Guide.md#2823-ensure-ram-password-policy-requires-at-least-one-lowercase-letter) | 1.8 | Ensure RAM password policy requires at least one lowercase letter |
| [2.8.24](Test%20Guides/Alibaba%20Cloud%20Test%20Guide.md#2824-ensure-ram-password-policy-require-at-least-one-symbol) | 1.9 | Ensure RAM password policy require at least one symbol |
| [2.8.25](Test%20Guides/Alibaba%20Cloud%20Test%20Guide.md#2825-ensure-ram-password-policy-require-at-least-one-number) | 1.10 | Ensure RAM password policy require at least one number |
| [2.8.26](Test%20Guides/Alibaba%20Cloud%20Test%20Guide.md#2826-ensure-ram-password-policy-requires-minimum-length-of-14-or-greater) | 1.11 | Ensure RAM password policy requires minimum length of 14 or greater |
| [2.8.27](Test%20Guides/Alibaba%20Cloud%20Test%20Guide.md#2827-ensure-ram-password-policy-expires-passwords-in-365-days-or-greater) | 1.13 | Ensure RAM password policy expires passwords in 365 days or greater |
| [2.8.28](Test%20Guides/Alibaba%20Cloud%20Test%20Guide.md#2828-ensure-ram-password-policy-temporarily-blocks-logon-after-5-incorrect-logon-attempts-within-an-hour) | 1.14 | Ensure RAM password policy temporarily blocks logon after 5 incorrect logon attempts within an hour |
| [2.9.4](Test%20Guides/Alibaba%20Cloud%20Test%20Guide.md#294-ensure-ram-password-policy-prevents-password-reuse) | 1.12 | Ensure RAM password policy prevents password reuse |
| [2.10.9](Test%20Guides/Alibaba%20Cloud%20Test%20Guide.md#2109-ensure-users-not-logged-on-for-90-days-or-longer-are-disabled-for-console-logon) | 1.5 | Ensure users not logged on for 90 days or longer are disabled for console logon |
| [2.11.17](Test%20Guides/Alibaba%20Cloud%20Test%20Guide.md#21117-avoid-the-use-of-the-root-account) | 1.1 | Avoid the use of the "root" account |
| [2.14.12](Test%20Guides/Alibaba%20Cloud%20Test%20Guide.md#21412-ensure-that-multi-factor-authentication-is-enabled-for-all-ram-users-that-have-a-console-password) | 1.4 | Ensure that multi-factor authentication is enabled for all RAM users that have a console password |
| [2.16.4](Test%20Guides/Alibaba%20Cloud%20Test%20Guide.md#2164-ensure-mfa-is-enabled-for-the-root-account) | 1.3 | Ensure MFA is enabled for the "root" account |
| [2.18.8](Test%20Guides/Alibaba%20Cloud%20Test%20Guide.md#2188-ensure-ram-policies-are-attached-only-to-groups-or-roles) | 1.16 | Ensure RAM policies are attached only to groups or roles |
| [3.4.2](Test%20Guides/Alibaba%20Cloud%20Test%20Guide.md#342-ensure-that-logging-is-enabled-for-oss-buckets) | 5.3 | Ensure that logging is enabled for OSS buckets |
| [3.5.3](Test%20Guides/Alibaba%20Cloud%20Test%20Guide.md#353-ensure-the-oss-used-to-store-actiontrail-logs-is-not-publicly-accessible) | 2.2 | Ensure the OSS used to store ActionTrail logs is not publicly accessible |
| [3.7.3](Test%20Guides/Alibaba%20Cloud%20Test%20Guide.md#373-ensure-that-the-latest-os-patches-for-all-virtual-machines-are-applied) | 4.5 | Ensure that the latest OS Patches for all Virtual Machines are applied |
| [3.9.28](Test%20Guides/Alibaba%20Cloud%20Test%20Guide.md#3928-ensure-log-monitoring-and-alerts-are-set-up-for-ram-role-changes) | 2.10 | Ensure log monitoring and alerts are set up for RAM Role changes |
| [3.9.29](Test%20Guides/Alibaba%20Cloud%20Test%20Guide.md#3929-ensure-log-monitoring-and-alerts-are-set-up-for-vpc-network-route-changes) | 2.12 | Ensure log monitoring and alerts are set up for VPC network route changes |
| [3.9.30](Test%20Guides/Alibaba%20Cloud%20Test%20Guide.md#3930-ensure-log-monitoring-and-alerts-are-set-up-for-vpc-changes) | 2.13 | Ensure log monitoring and alerts are set up for VPC changes |
| [3.9.31](Test%20Guides/Alibaba%20Cloud%20Test%20Guide.md#3931-ensure-log-monitoring-and-alerts-are-set-up-for-oss-permission-changes) | 2.14 | Ensure log monitoring and alerts are set up for OSS permission changes |
| [3.9.32](Test%20Guides/Alibaba%20Cloud%20Test%20Guide.md#3932-ensure-log-monitoring-and-alerts-are-set-up-for-rds-instance-configuration-changes) | 2.15 | Ensure log monitoring and alerts are set up for RDS instance configuration changes |
| [3.9.33](Test%20Guides/Alibaba%20Cloud%20Test%20Guide.md#3933-ensure-a-log-monitoring-and-alerts-are-set-up-for-unauthorized-api-calls) | 2.16 | Ensure a log monitoring and alerts are set up for unauthorized API calls |
| [3.9.34](Test%20Guides/Alibaba%20Cloud%20Test%20Guide.md#3934-ensure-a-log-monitoring-and-alerts-are-set-up-for-management-console-sign-in-without-mfa) | 2.17 | Ensure a log monitoring and alerts are set up for Management Console sign-in without MFA |
| [3.9.35](Test%20Guides/Alibaba%20Cloud%20Test%20Guide.md#3935-ensure-a-log-monitoring-and-alerts-are-set-up-for-usage-of-root-account) | 2.18 | Ensure a log monitoring and alerts are set up for usage of "root" account |
| [3.9.36](Test%20Guides/Alibaba%20Cloud%20Test%20Guide.md#3936-ensure-a-log-monitoring-and-alerts-are-set-up-for-oss-bucket-policy-changes) | 2.21 | Ensure a log monitoring and alerts are set up for OSS bucket policy changes |
| [3.10.11](Test%20Guides/Alibaba%20Cloud%20Test%20Guide.md#31011-ensure-audit-logs-for-multiple-cloud-resources-are-integrated-with-log-service) | 2.3 | Ensure audit logs for multiple cloud resources are integrated with Log Service |
| [3.11.20](Test%20Guides/Alibaba%20Cloud%20Test%20Guide.md#31120-ensure-that-actiontrail-are-configured-to-export-copies-of-all-log-entries) | 2.1 | Ensure that ActionTrail are configured to export copies of all Log entries |
| [3.11.21](Test%20Guides/Alibaba%20Cloud%20Test%20Guide.md#31121-ensure-virtual-network-flow-log-service-is-enabled) | 2.5 | Ensure virtual network flow log service is enabled |
| [4.2.11](Test%20Guides/Alibaba%20Cloud%20Test%20Guide.md#4211-ensure-legacy-networks-does-not-exist) | 3.1 | Ensure legacy networks does not exist |
| [4.2.12](Test%20Guides/Alibaba%20Cloud%20Test%20Guide.md#4212-ensure-routing-tables-for-vpc-peering-are-least-access) | 3.4 | Ensure routing tables for VPC peering are "least access" |
| [4.3.31](Test%20Guides/Alibaba%20Cloud%20Test%20Guide.md#4331-ensure-the-security-group-are-configured-with-fine-grained-rules) | 3.5 | Ensure the security group are configured with fine grained rules |
| [4.3.32](Test%20Guides/Alibaba%20Cloud%20Test%20Guide.md#4332-ensure-no-security-groups-allow-ingress-from-00000-to-port-22) | 4.3 | Ensure no security groups allow ingress from 0.0.0.0/0 to port 22 |
| [4.3.33](Test%20Guides/Alibaba%20Cloud%20Test%20Guide.md#4333-ensure-no-security-groups-allow-ingress-from-00000-to-port-3389) | 4.4 | Ensure no security groups allow ingress from 0.0.0.0/0 to port 3389 |
| [5.3.3](Test%20Guides/Alibaba%20Cloud%20Test%20Guide.md#533-ensure-that-secure-transfer-required-is-set-to-enabled) | 5.4 | Ensure that 'Secure transfer required' is set to 'Enabled' |
| [5.3.4](Test%20Guides/Alibaba%20Cloud%20Test%20Guide.md#534-ensure-that-url-signature-is-allowed-only-over-https) | 5.6 | Ensure that URL signature is allowed only over https |
| [5.5.11](Test%20Guides/Alibaba%20Cloud%20Test%20Guide.md#5511-ensure-that-oss-bucket-is-not-anonymously-or-publicly-accessible) | 5.1 | Ensure that OSS bucket is not anonymously or publicly accessible |
| [5.5.12](Test%20Guides/Alibaba%20Cloud%20Test%20Guide.md#5512-ensure-that-there-are-no-publicly-accessible-objects-in-storage-buckets) | 5.2 | Ensure that there are no publicly accessible objects in storage buckets |
| [5.6.2](Test%20Guides/Alibaba%20Cloud%20Test%20Guide.md#562-ensure-that-the-shared-url-signature-expires-within-an-hour) | 5.5 | Ensure that the shared URL signature expires within an hour |
| [6.3.12](Test%20Guides/Alibaba%20Cloud%20Test%20Guide.md#6312-ensure-that-rds-instance-requires-all-incoming-connections-to-use-ssl) | 6.1 | Ensure that RDS instance requires all incoming connections to use SSL |
| [6.4.4](Test%20Guides/Alibaba%20Cloud%20Test%20Guide.md#644-ensure-that-tde-is-set-to-enabled-for-applicable-database-instance) | 6.5 | Ensure that 'TDE' is set to 'Enabled' for applicable database instance |
| [6.5.9](Test%20Guides/Alibaba%20Cloud%20Test%20Guide.md#659-ensure-that-rds-instances-are-not-open-to-the-world) | 6.2 | Ensure that RDS Instances are not open to the world |
| [6.14.2](Test%20Guides/Alibaba%20Cloud%20Test%20Guide.md#6142-ensure-that-auditing-retention-is-greater-than-6-months) | 6.4 | Ensure that 'Auditing' Retention is 'greater than 6 months' |
| [6.15.13](Test%20Guides/Alibaba%20Cloud%20Test%20Guide.md#61513-ensure-parameter-log_connections-is-set-to-on-for-postgresql-database) | 6.7 | Ensure parameter 'log_connections' is set to 'ON' for PostgreSQL Database |
| [6.15.14](Test%20Guides/Alibaba%20Cloud%20Test%20Guide.md#61514-ensure-server-parameter-log_disconnections-is-set-to-on-for-postgresql-database-server) | 6.8 | Ensure server parameter 'log_disconnections' is set to 'ON' for PostgreSQL Database Server |
| [6.15.15](Test%20Guides/Alibaba%20Cloud%20Test%20Guide.md#61515-ensure-server-parameter-log_duration-is-set-to-on-for-postgresql-database-server) | 6.9 | Ensure server parameter 'log_duration' is set to 'ON' for PostgreSQL Database Server |


# 7 Tencent Cloud
| Spec | CIS 1.0.1 | Description |
|---|---|----------|
| [1.4.8](Test%20Guides/Tencent%20Cloud%20Test%20Guide.md#148-ensure-that-unattached-disks-are-encrypted) | 4.8 | Ensure that 'Unattached disks' are encrypted |
| [1.4.9](Test%20Guides/Tencent%20Cloud%20Test%20Guide.md#149-ensure-that-virtual-machines-disk-are-encrypted) | 4.9 | Ensure that 'Virtual Machine's disk' are encrypted |
| [2.7.21](Test%20Guides/Tencent%20Cloud%20Test%20Guide.md#2721-ensure-no-root-account-access-key-exists) | 1.2 | Ensure no root account access key exists |
| [2.7.22](Test%20Guides/Tencent%20Cloud%20Test%20Guide.md#2722-ensure-cam-policies-that-allow-full--administrative-privileges-are-not-created) | 1.15 | Ensure CAM policies that allow full "*:*" administrative privileges are not created |
| [2.8.29](Test%20Guides/Tencent%20Cloud%20Test%20Guide.md#2829-ensure-access-keys-are-rotated-every-90-days-or-less) | 1.6 | Ensure access keys are rotated every 90 days or less |
| [2.8.30](Test%20Guides/Tencent%20Cloud%20Test%20Guide.md#2830-ensure-cam-password-policy-requires-at-least-one-uppercase-letter) | 1.7 | Ensure CAM password policy requires at least one uppercase letter |
| [2.8.31](Test%20Guides/Tencent%20Cloud%20Test%20Guide.md#2831-ensure-cam-password-policy-requires-at-least-one-lowercase-letter) | 1.8 | Ensure CAM password policy requires at least one lowercase letter |
| [2.8.32](Test%20Guides/Tencent%20Cloud%20Test%20Guide.md#2832-ensure-cam-password-policy-require-at-least-one-special-character) | 1.9 | Ensure CAM password policy require at least one special character |
| [2.8.33](Test%20Guides/Tencent%20Cloud%20Test%20Guide.md#2833-ensure-cam-password-policy-require-at-least-one-digit) | 1.10 | Ensure CAM password policy require at least one digit |
| [2.8.34](Test%20Guides/Tencent%20Cloud%20Test%20Guide.md#2834-ensure-cam-password-policy-requires-minimum-length-of-14-or-greater) | 1.11 | Ensure CAM password policy requires minimum length of 14 or greater |
| [2.8.35](Test%20Guides/Tencent%20Cloud%20Test%20Guide.md#2835-ensure-cam-password-policy-expires-passwords-in-365-days) | 1.13 | Ensure CAM password policy expires passwords in 365 days |
| [2.8.36](Test%20Guides/Tencent%20Cloud%20Test%20Guide.md#2836-ensure-cam-password-policy-temporarily-blocks-logon-after-5-incorrect-logon-attempts-within-an-hour) | 1.14 | Ensure CAM password policy temporarily blocks logon after 5 incorrect logon attempts within an hour |
| [2.9.5](Test%20Guides/Tencent%20Cloud%20Test%20Guide.md#295-ensure-cam-password-policy-prevents-password-reuse) | 1.12 | Ensure CAM password policy prevents password reuse |
| [2.10.10](Test%20Guides/Tencent%20Cloud%20Test%20Guide.md#21010-ensure-users-not-logged-on-for-90-days-or-longer-are-disabled-for-console-logon) | 1.5 | Ensure users not logged on for 90 days or longer are disabled for console logon |
| [2.11.18](Test%20Guides/Tencent%20Cloud%20Test%20Guide.md#21118-avoid-the-use-of-the-root-account) | 1.1 | Avoid the use of the "root" account |
| [2.14.13](Test%20Guides/Tencent%20Cloud%20Test%20Guide.md#21413-ensure-that-multi-factor-authentication-is-enabled-for-all-cam-users-that-have-a-console-password) | 1.4 | Ensure that multi-factor authentication is enabled for all CAM users that have a console password |
| [2.16.5](Test%20Guides/Tencent%20Cloud%20Test%20Guide.md#2165-ensure-multi-factor-authentication-is-enabled-for-the-root-account) | 1.3 | Ensure Multi-factor Authentication is enabled for the "root" account |
| [2.18.9](Test%20Guides/Tencent%20Cloud%20Test%20Guide.md#2189-ensure-cam-policies-are-attached-only-to-groups-or-roles) | 1.16 | Ensure CAM policies are attached only to groups or roles |
| [3.4.3](Test%20Guides/Tencent%20Cloud%20Test%20Guide.md#343-ensure-that-logging-is-enabled-for-cos-buckets) | 4.3 | Ensure that logging is enabled for COS buckets |
| [3.5.4](Test%20Guides/Tencent%20Cloud%20Test%20Guide.md#354-ensure-the-cos-used-to-store-cloudaudit-logs-is-not-publicly-accessible) | 2.2 | Ensure the COS used to store CloudAudit logs is not publicly accessible |
| [3.9.37](Test%20Guides/Tencent%20Cloud%20Test%20Guide.md#3937-ensure-log-monitoring-and-alerts-are-set-up-for-cam-role-changes) | 2.9 | Ensure log monitoring and alerts are set up for CAM Role changes |
| [3.9.38](Test%20Guides/Tencent%20Cloud%20Test%20Guide.md#3938-ensure-log-monitoring-and-alerts-are-set-up-for-vpc-network-route-changes) | 2.11 | Ensure log monitoring and alerts are set up for VPC network route changes |
| [3.9.39](Test%20Guides/Tencent%20Cloud%20Test%20Guide.md#3939-ensure-log-monitoring-and-alerts-are-set-up-for-vpc-changes) | 2.12 | Ensure log monitoring and alerts are set up for VPC changes |
| [3.9.40](Test%20Guides/Tencent%20Cloud%20Test%20Guide.md#3940-ensure-log-monitoring-and-alerts-are-set-up-for-cos-permission-changes) | 2.13 | Ensure log monitoring and alerts are set up for COS permission changes |
| [3.9.41](Test%20Guides/Tencent%20Cloud%20Test%20Guide.md#3941-ensure-log-monitoring-and-alerts-are-set-up-for-cdb-instance-configuration-changes) | 2.14 | Ensure log monitoring and alerts are set up for CDB instance configuration changes |
| [3.9.42](Test%20Guides/Tencent%20Cloud%20Test%20Guide.md#3942-ensure-a-log-monitoring-and-alerts-are-set-up-to-monitor-management-console-sign-in-without-mfa) | 2.15 | Ensure a log monitoring and alerts are set up to monitor Management Console sign-in without MFA |
| [3.9.43](Test%20Guides/Tencent%20Cloud%20Test%20Guide.md#3943-ensure-a-log-monitoring-and-alerts-are-set-up-to-monitor-the-usage-of-root-account) | 2.16 | Ensure a log monitoring and alerts are set up to monitor the usage of "root" account |
| [3.9.44](Test%20Guides/Tencent%20Cloud%20Test%20Guide.md#3944-ensure-a-log-monitoring-and-alerts-are-set-up-to-monitor-cos-bucket-policy-changes) | 2.18 | Ensure a log monitoring and alerts are set up to monitor COS bucket policy changes |
| [3.10.12](Test%20Guides/Tencent%20Cloud%20Test%20Guide.md#31012-ensure-audit-logs-for-multiple-cloud-resources-are-integrated-with-cloud-log-service) | 2.3 | Ensure audit logs for multiple cloud resources are integrated with Cloud Log Service |
| [3.11.22](Test%20Guides/Tencent%20Cloud%20Test%20Guide.md#31122-ensure-that-cloudaudit-is-configured-to-export-all-operational-log-records) | 2.1 | Ensure that CloudAudit is configured to export all operational log records |
| [3.11.23](Test%20Guides/Tencent%20Cloud%20Test%20Guide.md#31123-ensure-virtual-network-flow-log-service-is-enabled) | 2.4 / 3.2 | Ensure virtual network flow log service is enabled |
| [4.2.13](Test%20Guides/Tencent%20Cloud%20Test%20Guide.md#4213-ensure-routing-tables-for-vpc-peering-are-least-access) | 3.3 | Ensure routing tables for VPC peering are "least access" |
| [4.3.34](Test%20Guides/Tencent%20Cloud%20Test%20Guide.md#4334-ensure-the-security-groups-are-configured-with-fine-grained-rules) | 3.4 | Ensure the security groups are configured with fine grained rules |
| [5.3.5](Test%20Guides/Tencent%20Cloud%20Test%20Guide.md#535-ensure-that-secure-transfer-required-is-set-to-enabled) | 4.4 | Ensure that 'Secure transfer required' is set to 'Enabled' |
| [5.5.13](Test%20Guides/Tencent%20Cloud%20Test%20Guide.md#5513-ensure-that-cos-bucket-is-not-anonymously-or-publicly-accessible) | 4.1 | Ensure that COS bucket is not anonymously or publicly accessible |
| [5.5.14](Test%20Guides/Tencent%20Cloud%20Test%20Guide.md#5514-ensure-that-there-are-no-publicly-accessible-objects-in-storage-buckets) | 4.2 | Ensure that there are no publicly accessible objects in storage buckets |
| [6.3.13](Test%20Guides/Tencent%20Cloud%20Test%20Guide.md#6313-ensure-tencentdb-for-mysql-instance-requires-all-incoming-connections-to-use-ssl) | 5.1 | Ensure TencentDB for MySQL instance requires all incoming connections to use SSL |
| [6.4.5](Test%20Guides/Tencent%20Cloud%20Test%20Guide.md#645-ensure-tencentdb-for-mysql-instance-has-tde-transparent-data-encryption-set-to-enabled) | 5.5 | Ensure TencentDB for MySQL instance has TDE (Transparent Data Encryption) set to 'Enabled' |
| [6.5.10](Test%20Guides/Tencent%20Cloud%20Test%20Guide.md#6510-ensure-tencentdb-for-mysql-instance-does-not-allow-public-access) | 5.2 | Ensure TencentDB for MySQL instance does not allow public access |
| [6.14.3](Test%20Guides/Tencent%20Cloud%20Test%20Guide.md#6143-ensure-auditing-retention-for-tencentdb-for-mysql-instance-is-greater-than-6-months) | 5.4 | Ensure 'Auditing Retention' for TencentDB for MySQL instance is greater than 6 months |


# 8 Snowflake
| Spec | CIS 2.0.1 | Description |
|---|---|----------|
| [2.3.9](Test%20Guides/Snowflake%20Test%20Guide.md#239-ensure-that-all-users-granted-the-accountadmin-role-have-a-verified-email-address-assigned) | 1.11 | Ensure that all users granted the ACCOUNTADMIN role have a verified email address assigned |
| [2.8.37](Test%20Guides/Snowflake%20Test%20Guide.md#2837-ensure-minimum-password-length-is-set-to-14-characters-or-more) | 1.5 | Ensure minimum password length is set to 14 characters or more |
| [2.8.38](Test%20Guides/Snowflake%20Test%20Guide.md#2838-ensure-that-legacy-service-users-are-migrated-to-service-users) | 1.6 | Ensure that legacy service users are migrated to service users |
| [2.8.39](Test%20Guides/Snowflake%20Test%20Guide.md#2839-ensure-authentication-key-pairs-are-rotated-at-least-every-90-days) | 1.7 | Ensure authentication key pairs are rotated at least every 90 days |
| [2.8.40](Test%20Guides/Snowflake%20Test%20Guide.md#2840-ensure-that-the-idle-session-timeout-is-set-to-15-minutes-or-less-for-users-with-the-accountadmin-and-securityadmin-roles) | 1.9 | Ensure that the idle session timeout is set to 15 minutes or less for users with the ACCOUNTADMIN and SECURITYADMIN roles |
| [2.8.41](Test%20Guides/Snowflake%20Test%20Guide.md#2841-ensure-that-an-account-level-authentication-policy-has-been-configured-to-require-network-policies-when-using-programmatic-access-tokens-pats) | 1.18 | Ensure that an account-level authentication policy has been configured to require network policies when using Programmatic Access Tokens (PATs) |
| [2.8.42](Test%20Guides/Snowflake%20Test%20Guide.md#2842-ensure-that-an-account-level-authentication-policy-has-been-configured-to-require-programmatic-access-tokens-be-rotated-at-least-every-90-days) | 1.19 | Ensure that an account-level authentication policy has been configured to require Programmatic Access Tokens be rotated at least every 90 days |
| [2.10.11](Test%20Guides/Snowflake%20Test%20Guide.md#21011-ensure-that-users-who-did-not-log-in-for-90-days-are-disabled) | 1.8 | Ensure that users who did not log in for 90 days are disabled |
| [2.11.19](Test%20Guides/Snowflake%20Test%20Guide.md#21119-limit-the-number-of-users-with-accountadmin-and-securityadmin) | 1.10 | Limit the number of users with ACCOUNTADMIN and SECURITYADMIN |
| [2.11.20](Test%20Guides/Snowflake%20Test%20Guide.md#21120-ensure-that-no-users-have-accountadmin-or-securityadmin-as-the-default-role) | 1.12 | Ensure that no users have ACCOUNTADMIN or SECURITYADMIN as the default role |
| [2.11.21](Test%20Guides/Snowflake%20Test%20Guide.md#21121-ensure-that-the-accountadmin-or-securityadmin-role-is-not-granted-to-any-custom-role) | 1.13 | Ensure that the ACCOUNTADMIN or SECURITYADMIN role is not granted to any custom role |
| [2.11.22](Test%20Guides/Snowflake%20Test%20Guide.md#21122-ensure-that-snowflake-tasks-are-not-owned-by-the-accountadmin-or-securityadmin-roles) | 1.14 | Ensure that Snowflake tasks are not owned by the ACCOUNTADMIN or SECURITYADMIN roles |
| [2.11.23](Test%20Guides/Snowflake%20Test%20Guide.md#21123-ensure-that-snowflake-tasks-do-not-run-with-the-accountadmin-or-securityadmin-role-privileges) | 1.15 | Ensure that Snowflake tasks do not run with the ACCOUNTADMIN or SECURITYADMIN role privileges |
| [2.11.24](Test%20Guides/Snowflake%20Test%20Guide.md#21124-ensure-that-snowflake-stored-procedures-are-not-owned-by-the-accountadmin-or-securityadmin-roles) | 1.16 | Ensure that Snowflake stored procedures are not owned by the ACCOUNTADMIN or SECURITYADMIN roles |
| [2.11.25](Test%20Guides/Snowflake%20Test%20Guide.md#21125-ensure-snowflake-stored-procedures-do-not-run-with-accountadmin-or-securityadmin-role-privileges) | 1.17 | Ensure Snowflake stored procedures do not run with ACCOUNTADMIN or SECURITYADMIN role privileges |
| [2.14.14](Test%20Guides/Snowflake%20Test%20Guide.md#21414-ensure-that-person-users-do-not-use-password-only-authentication) | 1.4 | Ensure that person users do not use password-only authentication |
| [2.17.2](Test%20Guides/Snowflake%20Test%20Guide.md#2172-ensure-single-sign-on-sso-is-configured-for-your-account--organization) | 1.1 | Ensure single sign-on (SSO) is configured for your account / organization |
| [2.17.3](Test%20Guides/Snowflake%20Test%20Guide.md#2173-ensure-that-snowflake-password-is-unset-for-scim-managed-users) | 1.3 | Ensure that Snowflake password is unset for SCIM-managed users |
| [3.9.45](Test%20Guides/Snowflake%20Test%20Guide.md#3945-ensure-monitoring-and-alerting-exist-for-accountadmin-and-securityadmin-role-grants) | 2.1 | Ensure monitoring and alerting exist for ACCOUNTADMIN and SECURITYADMIN role grants |
| [3.9.46](Test%20Guides/Snowflake%20Test%20Guide.md#3946-ensure-monitoring-and-alerting-exist-for-manage-grants-privilege-grants) | 2.2 | Ensure monitoring and alerting exist for MANAGE GRANTS privilege grants |
| [3.9.47](Test%20Guides/Snowflake%20Test%20Guide.md#3947-ensure-monitoring-and-alerting-exist-for-password-sign-in-without-mfa) | 2.3 | Ensure monitoring and alerting exist for password sign-in without MFA |
| [3.9.48](Test%20Guides/Snowflake%20Test%20Guide.md#3948-ensure-monitoring-and-alerting-exist-for-creation-update-and-deletion-of-security-integrations) | 2.4 | Ensure monitoring and alerting exist for creation, update and deletion of security integrations |
| [3.9.49](Test%20Guides/Snowflake%20Test%20Guide.md#3949-ensure-monitoring-and-alerting-exist-for-changes-to-network-policies-and-associated-objects) | 2.5 | Ensure monitoring and alerting exist for changes to network policies and associated objects |
| [3.9.50](Test%20Guides/Snowflake%20Test%20Guide.md#3950-ensure-monitoring-and-alerting-exist-for-scim-token-creation) | 2.6 | Ensure monitoring and alerting exist for SCIM token creation |
| [3.9.51](Test%20Guides/Snowflake%20Test%20Guide.md#3951-ensure-monitoring-and-alerting-exists-for-new-share-exposures) | 2.7 | Ensure monitoring and alerting exists for new share exposures |
| [3.9.52](Test%20Guides/Snowflake%20Test%20Guide.md#3952-ensure-monitoring-and-alerting-exists-for-changes-to-authentication-policies-and-associated-objects) | 2.9 | Ensure monitoring and alerting exists for changes to authentication policies and associated objects |
| [5.4.5](Test%20Guides/Snowflake%20Test%20Guide.md#545-ensure-aes-encryption-key-size-used-to-encrypt-files-stored-in-internal-stages-is-set-to-256-bits) | 4.2 | Ensure AES encryption key size used to encrypt files stored in internal stages is set to 256 bits |
| [5.5.15](Test%20Guides/Snowflake%20Test%20Guide.md#5515-ensure-that-the-require_storage_integration_for_stage_creation-account-parameter-is-set-to-true) | 4.5 | Ensure that the REQUIRE_STORAGE_INTEGRATION_FOR_STAGE_CREATION account parameter is set to true |
| [5.5.16](Test%20Guides/Snowflake%20Test%20Guide.md#5516-ensure-that-the-require_storage_integration_for_stage_operation-account-parameter-is-set-to-true) | 4.6 | Ensure that the REQUIRE_STORAGE_INTEGRATION_FOR_STAGE_OPERATION account parameter is set to true |
| [5.5.17](Test%20Guides/Snowflake%20Test%20Guide.md#5517-ensure-that-all-external-stages-have-storage-integrations) | 4.7 | Ensure that all external stages have storage integrations |
| [5.6.3](Test%20Guides/Snowflake%20Test%20Guide.md#563-ensure-that-the-prevent_unload_to_inline_url-account-parameter-is-set-to-true) | 4.8 | Ensure that the PREVENT_UNLOAD_TO_INLINE_URL account parameter is set to true |
