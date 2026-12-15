# Cloud App and Config Profile — Snowflake Test Guide

> Part of the [ADA Cloud App and Config Profile](../Cloud%20App%20and%20Config%20Specification.md). See the [Test Guide index](../Cloud%20App%20and%20Config%20Test%20Guide.md) for all supported cloud providers, and [`CHANGELOG.md`](../../CHANGELOG.md) for version history.

# Table of Contents

[# 2 Identity and Access Management](#2-identity-and-access-management)

[## 2.3 Establish and Maintain Contact Information for Reporting Security Incidents](#23-establish-and-maintain-contact-information-for-reporting-security-incidents)

[2.3.9 Ensure that all users granted the ACCOUNTADMIN role have a verified email address assigned](#239-ensure-that-all-users-granted-the-accountadmin-role-have-a-verified-email-address-assigned)

[## 2.8 Establish and Maintain a Secure Configuration Process](#28-establish-and-maintain-a-secure-configuration-process)

[2.8.37 Ensure minimum password length is set to 14 characters or more](#2837-ensure-minimum-password-length-is-set-to-14-characters-or-more)

[2.8.38 Ensure that legacy service users are migrated to service users](#2838-ensure-that-legacy-service-users-are-migrated-to-service-users)

[2.8.39 Ensure authentication key pairs are rotated at least every 90 days](#2839-ensure-authentication-key-pairs-are-rotated-at-least-every-90-days)

[2.8.40 Ensure that the idle session timeout is set to 15 minutes or less for users with the ACCOUNTADMIN and SECURITYADMIN roles](#2840-ensure-that-the-idle-session-timeout-is-set-to-15-minutes-or-less-for-users-with-the-accountadmin-and-securityadmin-roles)

[2.8.41 Ensure that an account-level authentication policy has been configured to require network policies when using Programmatic Access Tokens (PATs)](#2841-ensure-that-an-account-level-authentication-policy-has-been-configured-to-require-network-policies-when-using-programmatic-access-tokens-pats)

[2.8.42 Ensure that an account-level authentication policy has been configured to require Programmatic Access Tokens be rotated at least every 90 days](#2842-ensure-that-an-account-level-authentication-policy-has-been-configured-to-require-programmatic-access-tokens-be-rotated-at-least-every-90-days)

[## 2.10 Disable Dormant Accounts](#210-disable-dormant-accounts)

[2.10.11 Ensure that users who did not log in for 90 days are disabled](#21011-ensure-that-users-who-did-not-log-in-for-90-days-are-disabled)

[## 2.11 Restrict Administrator Privileges to Dedicated Administrator Accounts](#211-restrict-administrator-privileges-to-dedicated-administrator-accounts)

[2.11.19 Limit the number of users with ACCOUNTADMIN and SECURITYADMIN](#21119-limit-the-number-of-users-with-accountadmin-and-securityadmin)

[2.11.20 Ensure that no users have ACCOUNTADMIN or SECURITYADMIN as the default role](#21120-ensure-that-no-users-have-accountadmin-or-securityadmin-as-the-default-role)

[2.11.21 Ensure that the ACCOUNTADMIN or SECURITYADMIN role is not granted to any custom role](#21121-ensure-that-the-accountadmin-or-securityadmin-role-is-not-granted-to-any-custom-role)

[2.11.22 Ensure that Snowflake tasks are not owned by the ACCOUNTADMIN or SECURITYADMIN roles](#21122-ensure-that-snowflake-tasks-are-not-owned-by-the-accountadmin-or-securityadmin-roles)

[2.11.23 Ensure that Snowflake tasks do not run with the ACCOUNTADMIN or SECURITYADMIN role privileges](#21123-ensure-that-snowflake-tasks-do-not-run-with-the-accountadmin-or-securityadmin-role-privileges)

[2.11.24 Ensure that Snowflake stored procedures are not owned by the ACCOUNTADMIN or SECURITYADMIN roles](#21124-ensure-that-snowflake-stored-procedures-are-not-owned-by-the-accountadmin-or-securityadmin-roles)

[2.11.25 Ensure Snowflake stored procedures do not run with ACCOUNTADMIN or SECURITYADMIN role privileges](#21125-ensure-snowflake-stored-procedures-do-not-run-with-accountadmin-or-securityadmin-role-privileges)

[## 2.14 Require MFA for Externally-Exposed Applications](#214-require-mfa-for-externally-exposed-applications)

[2.14.14 Ensure that person users do not use password-only authentication](#21414-ensure-that-person-users-do-not-use-password-only-authentication)

[## 2.17 Centralize Access Control](#217-centralize-access-control)

[2.17.2 Ensure single sign-on (SSO) is configured for your account / organization](#2172-ensure-single-sign-on-sso-is-configured-for-your-account--organization)

[2.17.3 Ensure that Snowflake password is unset for SCIM-managed users](#2173-ensure-that-snowflake-password-is-unset-for-scim-managed-users)

[# 3 Logging and Monitoring](#3-logging-and-monitoring)

[## 3.9 Conduct Audit Log Reviews](#39-conduct-audit-log-reviews)

[3.9.45 Ensure monitoring and alerting exist for ACCOUNTADMIN and SECURITYADMIN role grants](#3945-ensure-monitoring-and-alerting-exist-for-accountadmin-and-securityadmin-role-grants)

[3.9.46 Ensure monitoring and alerting exist for MANAGE GRANTS privilege grants](#3946-ensure-monitoring-and-alerting-exist-for-manage-grants-privilege-grants)

[3.9.47 Ensure monitoring and alerting exist for password sign-in without MFA](#3947-ensure-monitoring-and-alerting-exist-for-password-sign-in-without-mfa)

[3.9.48 Ensure monitoring and alerting exist for creation, update and deletion of security integrations](#3948-ensure-monitoring-and-alerting-exist-for-creation-update-and-deletion-of-security-integrations)

[3.9.49 Ensure monitoring and alerting exist for changes to network policies and associated objects](#3949-ensure-monitoring-and-alerting-exist-for-changes-to-network-policies-and-associated-objects)

[3.9.50 Ensure monitoring and alerting exist for SCIM token creation](#3950-ensure-monitoring-and-alerting-exist-for-scim-token-creation)

[3.9.51 Ensure monitoring and alerting exists for new share exposures](#3951-ensure-monitoring-and-alerting-exists-for-new-share-exposures)

[3.9.52 Ensure monitoring and alerting exists for changes to authentication policies and associated objects](#3952-ensure-monitoring-and-alerting-exists-for-changes-to-authentication-policies-and-associated-objects)

[# 5 Storage](#5-storage)

[## 5.4 Encrypt Confidential Data at Rest](#54-encrypt-confidential-data-at-rest)

[5.4.5 Ensure AES encryption key size used to encrypt files stored in internal stages is set to 256 bits](#545-ensure-aes-encryption-key-size-used-to-encrypt-files-stored-in-internal-stages-is-set-to-256-bits)

[## 5.5 Configure Data Access Control Lists](#55-configure-data-access-control-lists)

[5.5.15 Ensure that the REQUIRE_STORAGE_INTEGRATION_FOR_STAGE_CREATION account parameter is set to true](#5515-ensure-that-the-require_storage_integration_for_stage_creation-account-parameter-is-set-to-true)

[5.5.16 Ensure that the REQUIRE_STORAGE_INTEGRATION_FOR_STAGE_OPERATION account parameter is set to true](#5516-ensure-that-the-require_storage_integration_for_stage_operation-account-parameter-is-set-to-true)

[5.5.17 Ensure that all external stages have storage integrations](#5517-ensure-that-all-external-stages-have-storage-integrations)

[## 5.6 Establish and Maintain a Secure Configuration Process](#56-establish-and-maintain-a-secure-configuration-process)

[5.6.3 Ensure that the PREVENT_UNLOAD_TO_INLINE_URL account parameter is set to true](#563-ensure-that-the-prevent_unload_to_inline_url-account-parameter-is-set-to-true)


# Overview

This document provides test procedures, evidence requirements, and verification criteria for the ADA Cloud App and Config Profile requirements applicable to Snowflake. Because Snowflake is a managed cloud data platform frequently used alongside an IaaS/PaaS cloud host (such as AWS, GCP, or Azure), applications that store or process in-scope confidential data in Snowflake are assessed against this Test Guide in addition to the Test Guide(s) for any other listed cloud platforms they use.

# Applicability

This document is intended for system and application administrators, security specialists, auditors, help desk, platform deployment, and/or DevOps personnel who plan to develop, deploy, assess, or secure solutions in the cloud.

# Acknowledgements

This test guide builds upon the work of the Center for Internet Security (CIS), specifically:

1. [CIS Snowflake Foundations Benchmark v2.0.1](https://workbench.cisecurity.org/benchmarks)

# 2 Identity and Access Management
## 2.3 Establish and Maintain Contact Information for Reporting Security Incidents

### Description

Establish and maintain contact information for parties that need to be informed of security incidents. Contacts may include internal staff, third-party vendors, law enforcement, cyber insurance providers, relevant government agencies, Information Sharing and Analysis Center (ISAC) partners, or other stakeholders. Verify contacts annually to ensure that information is up-to-date.


### Rationale

As time goes by -- and processes and people change within an organization -- it's important to keep contact information up to date so that information about a security incident reaches the right individuals promptly.

### Audit

---

### 2.3.9 Ensure that all users granted the ACCOUNTADMIN role have a verified email address assigned
**Platform:** Snowflake

**Rationale:** If users with the ACCOUNTADMIN role are not assigned working email addresses that are being monitored and if SAML2 certificate used in SSO integration is not proactively renewed, expiration of SAML2 certificate may break the SSO authentication flow. Similarly, uncaught expiration of SCIM access token may break the SCIM integration. Additionally, emails assigned to ACCOUNTADMIN users can be used by Snowflake Support to contact account administrators in urgent situations.

**External Reference:** CIS Snowflake Foundations Benchmark v2.0.1, Section 1.11

**Evidence**

**From Snowsight / SnowSQL:**

In a Snowsight worksheet or through the SnowSQL CLI:
1. List users with no email address set:

```sql
SELECT DISTINCT a.grantee_name as name, b.email is not null as has_email
FROM snowflake.account_usage.grants_to_users AS a
LEFT JOIN snowflake.account_usage.users AS b
    ON a.grantee_name = b.name
WHERE a.role = 'ACCOUNTADMIN'
AND a.deleted_on IS NULL
AND b.deleted_on IS NULL
AND NOT b.disabled;
```

2. Ensure that the query above does not return any results where has_email is false.
3. For each user with has_email set to true, describe the user:

```sql
  DESCRIBE USER <user_name>;
```

4. Ensure that the value of IS_EMAIL_VERIFIED is true.

**Required privileges:**

To be able to execute the above audit query, the caller must have the SECURITY_VIEWER role on the SNOWFLAKE database.

**Verification**

SQL audit output confirms that every active user granted the `ACCOUNTADMIN` role has a verified email address (`EMAIL` present and `HAS_MFA` / verified email check clean).

## 2.8 Establish and Maintain a Secure Configuration Process

### Description

Establish and maintain a secure configuration process for enterprise assets (end-user devices, including portable and mobile, non-computing/IoT devices, and servers) and software (operating systems and applications). Review and update documentation annually, or when significant enterprise changes occur that could impact this Safeguard.


### Rationale

This CIS Control provides guidance for securing hardware and software. As delivered by the CSP, the default configurations for operating systems and applications are normally geared toward ease-of-deployment and ease-of-use -- not security. Basic controls, open services and ports, default accounts or passwords, older (vulnerable) protocols, pre-installation of unneeded software -- all can be exploitable in their default state. Even if a strong initial configuration is developed and deployed in the cloud, it must be continually managed to avoid configuration drift as software is updated or patched, new security vulnerabilities are reported, and configurations are “tweaked” to allow the installation of new software or to support new operational requirements. If not, attackers will find opportunities to exploit both network- accessible services and client software.

### Audit

---

### 2.8.37 Ensure minimum password length is set to 14 characters or more
**Platform:** Snowflake

**Rationale:** While Snowflake recommends configuring SSO authentication for users and ensuring that SSO users do not have a password set, there may be exceptions when users still need to log in with a password (e.g., setting up a break-glass user with password login to recover from SSO outages). For those few users that still need to have a password, setting a password policy can help ensure that, throughout subsequent password changes, the passwords used remain complex and therefore harder to guess or brute- force. While the minimum password length is already set to 14 by default, password policies can override this behavior to as low as 8 characters, which would result in weaker passwords.

**External Reference:** CIS Snowflake Foundations Benchmark v2.0.1, Section 1.5

**Evidence**

**From Snowsight / SnowSQL:**

In a Snowsight worksheet or through the SnowSQL CLI:
1. List all users in the account alongside their effective password policy. Users need to be checked individually as any password policy set at the user-level overrides a password policy set on the account. WITH POLICY_REFERENCES AS ( SELECT POLICY_DB AS POLICY_DATABASE, POLICY_SCHEMA AS POLICY_SCHEMA, POLICY_ID AS POLICY_ID, POLICY_NAME AS POLICY_NAME, REF_ENTITY_NAME AS REF_ENTITY_NAME, REF_ENTITY_DOMAIN AS REF_ENTITY_DOMAIN FROM SNOWFLAKE.ACCOUNT_USAGE.POLICY_REFERENCES WHERE POLICY_KIND = 'PASSWORD_POLICY' AND REF_ENTITY_DOMAIN IN ('USER', 'ACCOUNT') ), PASSWORD_POLICIES AS ( SELECT POLICIES.NAME AS NAME, POLICIES.PASSWORD_MIN_LENGTH AS PASSWORD_MIN_LENGTH, REFS.REF_ENTITY_NAME AS REF_ENTITY_NAME, REFS.REF_ENTITY_DOMAIN AS REF_ENTITY_DOMAIN FROM SNOWFLAKE.ACCOUNT_USAGE.PASSWORD_POLICIES POLICIES LEFT OUTER JOIN POLICY_REFERENCES REFS ON REFS.POLICY_DATABASE = POLICIES.DATABASE AND REFS.POLICY_SCHEMA = POLICIES.SCHEMA AND REFS.POLICY_NAME = POLICIES.NAME WHERE POLICIES.DELETED IS NULL ) SELECT U.NAME, ACCOUNT_POLICIES.NAME AS ACCOUNT_POLICY_NAME, ACCOUNT_POLICIES.PASSWORD_MIN_LENGTH AS ACCOUNT_POLICY_MIN_LENGTH, USER_POLICIES.NAME AS USER_POLICY_NAME, USER_POLICIES.PASSWORD_MIN_LENGTH AS USER_POLICY_MIN_LENGTH FROM SNOWFLAKE.ACCOUNT_USAGE.USERS U LEFT OUTER JOIN PASSWORD_POLICIES USER_POLICIES ON U.NAME = USER_POLICIES.REF_ENTITY_NAME AND USER_POLICIES.REF_ENTITY_DOMAIN = 'USER' LEFT OUTER JOIN PASSWORD_POLICIES ACCOUNT_POLICIES ON ACCOUNT_POLICIES.REF_ENTITY_DOMAIN = 'ACCOUNT' WHERE IFNULL(USER_POLICIES.PASSWORD_MIN_LENGTH, IFNULL(ACCOUNT_POLICIES.PASSWORD_MIN_LENGTH, 14)) < 14 AND U.DELETED_ON IS NULL AND U.HAS_PASSWORD AND NOT U.DISABLED;
2. Ensure that the query above does not return any results.

**Verification**

SQL audit output confirms that every user's effective password policy (user-level or account-level) enforces `PASSWORD_MIN_LENGTH >= 14`.

---

### 2.8.38 Ensure that legacy service users are migrated to service users
**Platform:** Snowflake

**Rationale:** Password-based authentication has a set of disadvantages that increase probability of a security incident, especially when used without MFA: Passwords created by humans are generally more predictable and less random than keys generated by a computer. Consequently, passwords are easier to brute force both online (against a live service) or offline (against a hashed password database). Passwords are usually transmitted over the network and can be leaked when the transmission channel is insecure or when an application is accidentally misconfigured to log passwords. Passwords are easier to leak by writing them down on a sticky note attached to the back of a keyboard. It is easier to trick (phish) a user into revealing their password to an unauthorized party. Using more secure authentication options, such as Workload Identity Federation, and OAuth helps with mitigating the aforementioned issues.

**External Reference:** CIS Snowflake Foundations Benchmark v2.0.1, Section 1.6

**Evidence**

**From Snowsight UI:**

1. Go to https://app.snowflake.com/ and sign into your Snowflake account.
2. On the left side navigation bar, hover over Governance & security, then click on Trust Center.
3. On the Strong authentication progress tile, click on View hub.
4. Under Prioritize your remediation efforts, select By user. Under the User type filter, select Legacy Service.
5. Ensure that no users are listed.

**Required privileges:**

Running the above requires the SNOWFLAKE.TRUST_CENTER_VIEWER application role on the Snowflake database.

**Verification**

SQL audit output returns zero active users of type `LEGACY_SERVICE`.

---

### 2.8.39 Ensure authentication key pairs are rotated at least every 90 days
**Platform:** Snowflake

**Rationale:** Periodic authentication key pair rotation mitigates the threat of compromised or leaked keys. It reduces the window of opportunity during which a given key is valid and can be used by a threat actor.

**External Reference:** CIS Snowflake Foundations Benchmark v2.0.1, Section 1.7

**Evidence**

**From Snowsight / SnowSQL:**

In a Snowsight worksheet or through the SnowSQL CLI:
1. Parse the account query history and output all users and key pair names for key pairs that were set more than 180 days ago.

```sql
WITH FILTERED_QUERY_HISTORY AS (
    -- Extract necessary fields and apply initial filters
    SELECT END_TIME AS SET_TIME,
        UPPER(REGEXP_SUBSTR(REGEXP_REPLACE((QUERY_TEXT, 'IF\\s+(NOT)?
\\s*EXISTS', ''), 'USER\\s+"?([\\w]+)"?', 1, 1, 'i', 1)) AS
PROCESSED_USERNAME,
        QUERY_TEXT
    FROM SNOWFLAKE.ACCOUNT_USAGE.QUERY_HISTORY
    WHERE EXECUTION_STATUS = 'SUCCESS'
        AND QUERY_TYPE IN ('ALTER_USER', 'CREATE_USER')
        AND TO_DATE(SET_TIME) < DATEADD(day, -90, CURRENT_DATE())
        AND (QUERY_TEXT ILIKE '%rsa_public_key%' OR QUERY_TEXT ILIKE
'%rsa_public_key_2%')
),
EXTRACTED_KEYS AS (
    SELECT SET_TIME,
        PROCESSED_USERNAME,
        CASE
            WHEN POSITION('rsa_public_key' IN LOWER(QUERY_TEXT)) > 0 THEN
'rsa_public_key'
            WHEN POSITION('rsa_public_key_2' IN LOWER(QUERY_TEXT)) > 0 THEN
'rsa_public_key_2'
            ELSE NULL
        END AS RSA_KEY_NAME
    FROM FILTERED_QUERY_HISTORY
    WHERE POSITION('rsa_public_key' IN LOWER(QUERY_TEXT)) > 0 OR
POSITION('rsa_public_key_2' IN LOWER(QUERY_TEXT)) > 0
),
RECENT_KEYS AS (
    SELECT EK.SET_TIME,
        EK.PROCESSED_USERNAME AS USERNAME,
        EK.RSA_KEY_NAME AS RSA_PUBLIC_KEY,
        ROW_NUMBER() OVER (PARTITION BY ek.processed_username,
ek.rsa_key_name ORDER BY ek.set_time DESC) AS rnum
    FROM EXTRACTED_KEYS EK
        INNER JOIN SNOWFLAKE.ACCOUNT_USAGE.USERS AU ON EK.PROCESSED_USERNAME
= AU.NAME
    WHERE AU.DELETED_ON IS NULL
      AND AU.HAS_RSA_PUBLIC_KEY = true
        AND AU.DISABLED = FALSE
        AND EK.RSA_KEY_NAME IS NOT NULL
)
-- Select the most recent RSA key name for each user
SELECT SET_TIME,
    USERNAME,
    RSA_PUBLIC_KEY
FROM RECENT_KEYS
WHERE RNUM = 1;
```

2. Ensure that the query above does not return any results. Note: This query above is limited by the query history length that goes back to 360 days only. Key pairs set more than 360 days ago will not be surfaced by this query.

**Required privileges:**

To run the query above, the caller needs the: The SECURITY_VIEWER role on the Snowflake database. The GOVERNANCE_VIEWER role on the Snowflake database.

**Verification**

SQL audit output confirms that all active RSA authentication key pairs across Snowflake users have been rotated within the past 90 days.

---

### 2.8.40 Ensure that the idle session timeout is set to 15 minutes or less for users with the ACCOUNTADMIN and SECURITYADMIN roles
**Platform:** Snowflake

**Rationale:** Tightening up the idle session timeout reduces sensitive data exposure risk when users forget to sign out of Snowflake and an unauthorized person gains access to their device.

**External Reference:** CIS Snowflake Foundations Benchmark v2.0.1, Section 1.9

**Evidence**

**From Snowsight / SnowSQL:**

In the Snowsight UI or from the SnowSQL CLI:
1. Identify all users with the ACCOUNTADMIN and SECURITYADMIN roles with session timeout greater than 15 minutes or not explicitly set, thus defaulting to 240 minutes. Users need to be checked individually as any session policy set at the user-level overrides a session policy set on the account.

```sql
WITH SESSION_POLICIES AS (
SELECT *
    FROM SNOWFLAKE.ACCOUNT_USAGE.POLICY_REFERENCES A
    JOIN SNOWFLAKE.ACCOUNT_USAGE.SESSION_POLICIES B
    ON A.POLICY_ID = B.ID
    WHERE B.DELETED IS NULL
  ),
  USER_SESSION_POLICIES AS (
    SELECT *
    FROM SESSION_POLICIES
    WHERE REF_ENTITY_DOMAIN = 'USER'
  ),
  ACCOUNT_SESSION_POLICIES as (
    SELECT *
    FROM SESSION_POLICIES
    WHERE REF_ENTITY_DOMAIN = 'ACCOUNT'
  ),
  ADMIN_USERS as (
    SELECT
      DISTINCT
        GRANTEE_NAME
     FROM
       SNOWFLAKE.ACCOUNT_USAGE.GRANTS_TO_USERS
     WHERE
       DELETED_ON IS NULL
       AND NOT DISABLED
       AND ROLE IN ('ACCOUNTADMIN','SECURITYADMIN')
  )
  SELECT
    U.GRANTEE_NAME AS USER_NAME,
    P_ACC.NAME AS ACCOUNT_POLICY,
    P_ACC.SESSION_IDLE_TIMEOUT_MINS AS ACCOUNT_TIMEOUT_MINS,
    P_ACC.SESSION_UI_IDLE_TIMEOUT_MINS AS ACCOUNT_UI_TIMEOUT_MINS,
    P_USER.NAME AS USER_POLICY,
    P_USER.SESSION_IDLE_TIMEOUT_MINS AS USER_TIMEOUT_MINS,
    P_USER.SESSION_UI_IDLE_TIMEOUT_MINS AS USER_UI_TIMEOUT_MINS
    FROM ACCOUNT_SESSION_POLICIES P_ACC
    FULL OUTER JOIN ADMIN_USERS U ON (1=1)
    LEFT JOIN USER_SESSION_POLICIES P_USER ON (U.GRANTEE_NAME =
P_USER.REF_ENTITY_NAME)
    WHERE
      CASE
      WHEN USER_POLICY IS NULL THEN (ACCOUNT_POLICY IS NULL OR
ACCOUNT_TIMEOUT_MINS > 15 OR ACCOUNT_UI_TIMEOUT_MINS > 15)
      ELSE (USER_TIMEOUT_MINS > 15 OR USER_UI_TIMEOUT_MINS)
  END;
```

1. Ensure that the query above does not return any users. Note: Latency for the session policy view can be up to 2 hours.

**Verification**

SQL audit output confirms that every user with `ACCOUNTADMIN` or `SECURITYADMIN` has an effective session policy with `SESSION_IDLE_TIMEOUT_MINS <= 15` (and `SESSION_UI_IDLE_TIMEOUT_MINS <= 15`).

---

### 2.8.41 Ensure that an account-level authentication policy has been configured to require network policies when using Programmatic Access Tokens (PATs)
**Platform:** Snowflake

**Rationale:** While PATs are more secure than passwords due to their ephemeral nature, PATs are at risk of being accidentally leaked and used by a threat actor to log in. A network policy provides a second line of defense to ensure that logins to the user only come from known, trusted IP addresses.

**External Reference:** CIS Snowflake Foundations Benchmark v2.0.1, Section 1.18

**Evidence**

**From Snowsight / SnowSQL:**

In a Snowsight worksheet or through the SnowSQL CLI:
1. Lookup the authentication policy assigned to the account:

```sql
SHOW AUTHENTICATION POLICIES ON ACCOUNT;
```

2. Ensure the above query returns 1 result.
3. Describe the authentication policy returned above.

```sql
DESCRIBE AUTHENTICATION POLICY <policy_name>;
```

4. Ensure the value of NETWORK_POLICY_EVALUATION in the PAT_POLICY property is set to ENFORCED_REQUIRED.

**Verification**

SQL audit output confirms that the active account-level authentication policy enforces `PAT_POLICY = (NETWORK_POLICY_EVALUATION = ENFORCED_REQUIRED)`.

---

### 2.8.42 Ensure that an account-level authentication policy has been configured to require Programmatic Access Tokens be rotated at least every 90 days
**Platform:** Snowflake

**Rationale:** More frequent rotation of credentials mitigates the risk of a compromised or leaked PAT. It reduces the window of opportunity during which a given PAT is valid and can be used by a threat actor.

**External Reference:** CIS Snowflake Foundations Benchmark v2.0.1, Section 1.19

**Evidence**

**From Snowsight / SnowSQL:**

In a Snowsight worksheet or through the SnowSQL CLI:
1. Lookup the authentication policy assigned to the account:

```sql
SHOW AUTHENTICATION POLICIES ON ACCOUNT;
```

2. Ensure the above query returns 1 result.
3. Describe the authentication policy returned above.

```sql
 DESCRIBE AUTHENTICATION POLICY <policy_name>;
```

4. Ensure the value of MAX_EXPIRY_IN_DAYS in the PAT_POLICY property is set to 90 or less.

**Verification**

SQL audit output confirms that the active account-level authentication policy enforces `PAT_POLICY` maximum token expiration of 90 days or less.

## 2.10 Disable Dormant Accounts

### Description

Delete or disable any dormant accounts after a period of 45 days of inactivity, where supported.


### Rationale

Ensuring that dormant accounts are disabled when they're no longer needed reduces the target area for malicious users.

### Audit

---

### 2.10.11 Ensure that users who did not log in for 90 days are disabled
**Platform:** Snowflake

**Rationale:** Disabling inactive user accounts supports the principle of least privilege and generally reduces attack surface.

**External Reference:** CIS Snowflake Foundations Benchmark v2.0.1, Section 1.8

**Evidence**

**From Snowsight UI:**

1. Go to https://app.snowflake.com/ and sign into your Snowflake account.
2. On the left side navigation bar, hover over Governance & security, then click on Users & roles.
3. Under the Users tab, sort by LAST LOGIN .
4. Ensure that all users whose last login is older than 90 days have STATUS set to Disabled.

**From Snowsight / SnowSQL:**

In a Snowsight worksheet or through the SnowSQL CLI:
1. List all users in the account who have not logged in in the past 90 days

```sql
SELECT NAME, CREATED_ON, LAST_SUCCESS_LOGIN
FROM SNOWFLAKE.ACCOUNT_USAGE.USERS
WHERE DELETED_ON IS NULL
    AND NOT DISABLED
    AND CREATED_ON < CURRENT_DATE() - INTERVAL '90 day'
    AND (LAST_SUCCESS_LOGIN IS NULL OR LAST_SUCCESS_LOGIN < CURRENT_DATE() -
INTERVAL '90 day')
    AND NAME != 'SNOWFLAKE';
```

2. Ensure the query above does not return any results.

**Verification**

SQL audit output returns zero enabled Snowflake users who have not logged in for 90 days or more.

## 2.11 Restrict Administrator Privileges to Dedicated Administrator Accounts

### Description

Restrict administrator privileges to dedicated administrator accounts on enterprise assets. Conduct general computing activities, such as internet browsing, email, and productivity suite use, from the user’s primary, non-privileged account.


### Rationale

As a matter of good practice, users who can take administrative actions should use regular permissions for routine actions that do not require administrative privileges. This reduces the damage that could occur if the user encounters a malicious exploit attempt.

### Audit

---

### 2.11.19 Limit the number of users with ACCOUNTADMIN and SECURITYADMIN
**Platform:** Snowflake

**Rationale:** While it is important to apply the principle of least privilege to all access grants, it is especially important to apply it to highly privileged roles. Examples of such roles are ACCOUNTADMIN, SECURITYADMIN and their equivalents. The fewer users with full administrator privileges, the smaller the attack surface and the probability of a full account compromise.

**External Reference:** CIS Snowflake Foundations Benchmark v2.0.1, Section 1.10

**Evidence**

**From Snowsight UI:**

1. Go to https://app.snowflake.com/ and sign into your Snowflake account.
2. On the left side navigation bar, hover over Governance & security, then click on Users & roles.
3. Ensure that a limited number of users have the ACCOUNTADMIN or SECURITYADMIN roles.

**From Snowsight / SnowSQL:**

In a Snowsight worksheet or through the SnowSQL CLI:
1. List all the users granted the ACCOUNTADMIN or SECURITYADMIN roles:

```sql
SELECT DISTINCT A.GRANTEE_NAME AS NAME,
A.ROLE
FROM SNOWFLAKE.ACCOUNT_USAGE.GRANTS_TO_USERS AS A
LEFT JOIN SNOWFLAKE.ACCOUNT_USAGE.USERS AS B ON A.GRANTEE_NAME =
B.NAME
WHERE A.ROLE IN ('ACCOUNTADMIN', 'SECURITYADMIN')
AND A.DELETED_ON IS NULL
AND B.DELETED_ON IS NULL
AND NOT B.DISABLED
ORDER BY A.ROLE;
```

2. Ensure that the query above returns a small number of users (e.g., less than 10). To ensure that access is not being lost, the number of account users should be at least 2. Privileges required: To be able to execute the query above, the caller must have the role SECURITY_VIEWER on the Snowflake databases.

**Verification**

SQL audit output confirms that the number of users granted `ACCOUNTADMIN` and `SECURITYADMIN` is minimized (at least 2 for resilience, strictly limited to designated administrators), and the developer affirms each assignment.

---

### 2.11.20 Ensure that no users have ACCOUNTADMIN or SECURITYADMIN as the default role
**Platform:** Snowflake

**Rationale:** When ACCOUNTADMIN is not set as a default user role, it forces account administrators to explicitly change their role to ACCOUNTADMIN each time they log in. This can help make account administrators aware of the purpose of roles in the system, prevent them from inadvertently using the ACCOUNTADMIN role for non-administrative tasks, and encourage them to change to the appropriate role for a given task. Same logic applies to the SECURITYADMIN role.

**External Reference:** CIS Snowflake Foundations Benchmark v2.0.1, Section 1.12

**Evidence**

**From Snowsight / SnowSQL:**

In a Snowsight worksheet or through the SnowSQL CLI:
1. List users with ACCOUNTADMIN or SECURITYADMIN as the default role:

```sql
SELECT NAME, DEFAULT_ROLE
FROM SNOWFLAKE.ACCOUNT_USAGE.USERS
WHERE DEFAULT_ROLE IN ('ACCOUNTADMIN', 'SECURITYADMIN')
AND DELETED_ON IS NULL
AND NOT DISABLED;
```

2. Ensure that the query above does not return any users.

**Required privileges:**

Running the query above requires the security_viewer role on the Snowflake database

**Verification**

SQL audit output returns zero active users whose `DEFAULT_ROLE` is `ACCOUNTADMIN` or `SECURITYADMIN`.

---

### 2.11.21 Ensure that the ACCOUNTADMIN or SECURITYADMIN role is not granted to any custom role
**Platform:** Snowflake

**Rationale:** Granting ACCOUNTADMIN role to any custom role effectively elevates privileges of that role to the ACCOUNTADMIN role privileges. Roles that include the ACCOUNTADMIN role can then be mistakenly used in access grants that do not require ACCOUNTADMIN privileges thus violating the principle of least privilege and increasing the attack surface. The same logic applies to the SECURITYADMIN role.

**External Reference:** CIS Snowflake Foundations Benchmark v2.0.1, Section 1.13

**Evidence**

**From Snowsight / SnowSQL:**

In a Snowsight worksheet or through the SnowSQL CLI:
1. List all custom roles granted ACCOUNTADMIN or SECURITYADMIN(excluding the SECURITYADMIN grant to ACCOUNTADMIN):

```sql
SELECT GRANTEE_NAME AS CUSTOM_ROLE,
PRIVILEGE AS GRANTED_PRIVILEGE,
NAME AS GRANTED_ROLE
FROM SNOWFLAKE.ACCOUNT_USAGE.GRANTS_TO_ROLES
WHERE GRANTED_ON = 'ROLE'
  AND NAME IN ('ACCOUNTADMIN','SECURITYADMIN')
  AND DELETED_ON IS NULL
  -- ACCOUNTADMIN is always granted SECURITYADMIN
  AND NOT (GRANTEE_NAME='ACCOUNTADMIN' AND NAME='SECURITYADMIN');
```

2. Ensure that the query above returns no results.

**Required privileges:**

The query requires the SECURITY_VIEWER role on the Snowflake database.

**Verification**

SQL audit output returns zero custom roles that have been granted `ACCOUNTADMIN` or `SECURITYADMIN`.

---

### 2.11.22 Ensure that Snowflake tasks are not owned by the ACCOUNTADMIN or SECURITYADMIN roles
**Platform:** Snowflake

**Rationale:** The principle of least privilege requires that every identity, including service identities, is only given privileges that are necessary to complete its job. If a threat actor finds a way to influence or hijack the task execution flow, they may be able to exploit privileges given to the task. In the case of an ACCOUNTADMIN or SECURITYADMIN roles, that may lead to a full account takeover. Additionally, a mistake in the task implementation coupled with excessive privileges may lead to a reliability incident, e.g. accidentally dropping database objects.

**External Reference:** CIS Snowflake Foundations Benchmark v2.0.1, Section 1.14

**Evidence**

**From Snowsight / SnowSQL:**

In a Snowsight worksheet or through the SnowSQL CLI:
1. List all tasks owned by the ACCOUNTADMIN or SECURITYADMIN roles:

```sql
SELECT NAME AS STORED_PROCEDURE_NAME,
 GRANTED_TO,
 GRANTEE_NAME AS ROLE_NAME,
 PRIVILEGE
FROM SNOWFLAKE.ACCOUNT_USAGE.GRANTS_TO_ROLES
WHERE GRANTED_ON = 'TASK'
AND DELETED_ON IS NULL
AND GRANTED_TO = 'ROLE'
AND PRIVILEGE = 'OWNERSHIP'
AND GRANTEE_NAME IN ('ACCOUNTADMIN' , 'SECURITYADMIN');
```

2. Ensure that the query above does not return any results.

**Verification**

SQL audit output returns zero Snowflake tasks owned by `ACCOUNTADMIN` or `SECURITYADMIN`.

---

### 2.11.23 Ensure that Snowflake tasks do not run with the ACCOUNTADMIN or SECURITYADMIN role privileges
**Platform:** Snowflake

**Rationale:** The principle of least privilege requires that every identity, including service identities, is only given privileges that are necessary to complete its job. If a threat actor finds a way to influence or hijack the task execution flow, they may be able to exploit privileges given to the task. In the case of an ACCOUNTADMIN or SECURITYADMIN roles, that may lead to a full account takeover. Additionally, a mistake in the task implementation coupled with excessive privileges may lead to a reliability incident, e.g. accidentally dropping database objects.

**External Reference:** CIS Snowflake Foundations Benchmark v2.0.1, Section 1.15

**Evidence**

**From Snowsight / SnowSQL:**

In a Snowsight worksheet or through the SnowSQL CLI:
1. List all tasks that have privileges granted to ACCOUNTADMIN or SECURITYADMIN roles:

```sql
SELECT NAME AS STORED_PROCEDURE_NAME,
GRANTED_TO,
GRANTEE_NAME AS ROLE_NAME,
PRIVILEGE
FROM SNOWFLAKE.ACCOUNT_USAGE.GRANTS_TO_ROLES
WHERE GRANTED_ON = 'TASK'
AND DELETED_ON IS NULL
AND GRANTED_TO = 'ROLE'
AND GRANTEE_NAME IN ('ACCOUNTADMIN' , 'SECURITYADMIN');
```

2. Ensure that the query above does not return any results.

**Verification**

SQL audit output returns zero Snowflake tasks executing with `ACCOUNTADMIN` or `SECURITYADMIN` role privileges.

---

### 2.11.24 Ensure that Snowflake stored procedures are not owned by the ACCOUNTADMIN or SECURITYADMIN roles
**Platform:** Snowflake

**Rationale:** The principle of least privilege requires that every identity, including service identities, is only given privileges that are necessary to complete its job. If a threat actor finds a way to influence or hijack the stored procedure execution flow, they may be able to exploit privileges given to the stored procedure. In the case of an ACCOUNTADMIN or SECURITYADMIN roles, that may lead to a full account takeover. Additionally, a mistake in the stored procedure implementation coupled with excessive privileges may lead to a reliability incident, e.g. accidentally dropping database objects.

**External Reference:** CIS Snowflake Foundations Benchmark v2.0.1, Section 1.16

**Evidence**

**From Snowsight / SnowSQL:**

In a Snowsight worksheet or through the SnowSQL CLI:
1. Find all stored procedures that are owned by the ACCOUNTADMIN or SECURITYADMIN roles.

```sql
SELECT *
FROM SNOWFLAKE.ACCOUNT_USAGE.PROCEDURES
WHERE DELETED IS NULL
AND PROCEDURE_OWNER IN ('ACCOUNTADMIN','SECURITYADMIN');
```

2. Ensure that the query above does not return any results.

**Verification**

SQL audit output returns zero Snowflake stored procedures owned by `ACCOUNTADMIN` or `SECURITYADMIN`.

---

### 2.11.25 Ensure Snowflake stored procedures do not run with ACCOUNTADMIN or SECURITYADMIN role privileges
**Platform:** Snowflake

**Rationale:** The principle of least privilege requires that every identity, including service identities, is only given privileges that are necessary to complete its job. If a threat actor finds a way to influence or hijack the stored procedure execution flow, they may be able to exploit privileges given to the stored procedure. In the case of an ACCOUNTADMIN or SECURITYADMIN roles, that may lead to a full account takeover. Additionally, a mistake in the stored procedure implementation coupled with excessive privileges may lead to a reliability incident, e.g. accidentally dropping database objects.

**External Reference:** CIS Snowflake Foundations Benchmark v2.0.1, Section 1.17

**Evidence**

**From Snowsight / SnowSQL:**

In a Snowsight worksheet or using the SnowSQL CLI:
1. Find the list of stored procedures that run with ACCOUNTADMIN or SECURITYADMIN role privileges:

```sql
SELECT NAME AS STORED_PROCEDURE_NAME,
GRANTED_TO,
GRANTEE_NAME AS ROLE_NAME
FROM SNOWFLAKE.ACCOUNT_USAGE.GRANTS_TO_ROLES
WHERE GRANTED_ON = 'PROCEDURE'
AND DELETED_ON IS NULL
AND GRANTED_TO = 'ROLE'
AND GRANTEE_NAME IN ('ACCOUNTADMIN' , 'SECURITYADMIN');
```

2. Ensure that the query above does not return any results.

**Verification**

SQL audit output returns zero Snowflake stored procedures executing with `ACCOUNTADMIN` or `SECURITYADMIN` role privileges.

## 2.14 Require MFA for Externally-Exposed Applications

### Description

Require all externally-exposed enterprise or third-party applications to enforce MFA, where supported. Enforcing MFA through a directory service or SSO provider is a satisfactory implementation of this Safeguard.


### Rationale

Requiring MFA makes it harder for malicious attackers to takeover accounts, e.g., by re-using username and password combinations that have become leaked from other systems

### Audit

---

### 2.14.14 Ensure that person users do not use password-only authentication
**Platform:** Snowflake

**Rationale:** MFA mitigates security threats of users creating weak passwords and user passwords being stolen or accidentally leaked.

**External Reference:** CIS Snowflake Foundations Benchmark v2.0.1, Section 1.4

**Evidence**

**From Snowsight UI:**

1. Go to https://app.snowflake.com/ and sign into your Snowflake account.
2. On the left side navigation bar, hover over Governance & security, then click on Trust Center.
3. On the Strong authentication progress tile, click on View hub.
4. Under Prioritize your remediation efforts, select By user. Under the User type filter, select Person.
5. Ensure that no users are listed.

**Required privileges:**

Running the above requires the SNOWFLAKE.TRUST_CENTER_VIEWER application role on the Snowflake database

**Verification**

Snowsight Trust Center / SQL audit output returns zero `PERSON` users authenticating with password-only credentials (all person users enforce MFA, SSO, or key-pair/strong auth).

## 2.17 Centralize Access Control

### Description

Centralize access control for all enterprise assets through a directory service or SSO provider, where supported.


### Rationale

Centralizing makes administration simpler and therefore reduces risks related to unauthorized account creation or usage.

### Audit

---

### 2.17.2 Ensure single sign-on (SSO) is configured for your account / organization
**Platform:** Snowflake

**Rationale:** Configuring your Snowflake authentication so that users can log in using SSO reduces the attack surface for your organization because users only log in once across multiple applications and do not have to manage a separate set of credentials for their Snowflake account.

**External Reference:** CIS Snowflake Foundations Benchmark v2.0.1, Section 1.1

**Evidence**

**From Snowsight / SnowSQL:**

In a Snowsight worksheet or through the SnowSQL CLI:
1. List all the security integrations in your account.

```sql
SHOW SECURITY INTEGRATIONS;
```

2. Ensure that there are security integrations of type SAML2 and EXTERNAL_OAUTH configured for an account.

```sql
SELECT *
FROM TABLE(RESULT_SCAN(LAST_QUERY_ID()))
WHERE ("type" LIKE 'EXTERNAL_OAUTH%' OR "type" LIKE 'SAML2')
AND "enabled" = TRUE;
```

3. Ensure that there is an SSO integration configured for the account. Note: The presence of a configured security integration does not mean that it is configured correctly and working. Configuration correctness should be explicitly tested

**Required privileges:**

To be able to execute the above audit query above, the caller needs the USAGE privilege on every security integration in your Snowflake account.

**Verification**

SQL audit output confirms that an enabled `SAML2` or `EXTERNAL_OAUTH` security integration is configured for the account/organization and functioning for user sign-in.

---

### 2.17.3 Ensure that Snowflake password is unset for SCIM-managed users
**Platform:** Snowflake

**Rationale:** Allowing users to sign in with Snowflake passwords in the presence of a configured third-party identity provider SSO may undermine mandatory security controls configured on the SSO and degrade the security posture of the account. For example, the SSO sign-in flow may be configured to require multi-factor authentication (MFA), whereas the Snowflake password sign-in flow may not. Note: This benchmark does not preclude configuration of key pair authentication for SSO users. Key pair authentication may be necessary for users to interact with Snowflake programmatically or through third party tools. To mitigate the risk of users not being able to sign-in due to SSO provider outage, ensure that at least one SSO break-glass user exists with Snowflake password reset privileges for account users. This break-glass user should be able to sign in using a Snowflake native password (coupled with MFA) or a key pair.

**External Reference:** CIS Snowflake Foundations Benchmark v2.0.1, Section 1.3

**Evidence**

**From Snowsight / SnowSQL:**

In a Snowsight worksheet or through the SnowSQL CLI:
1. Identify the SCIM security integration in your account:

```sql
SHOW SECURITY INTEGRATIONS ->> SELECT "name" FROM $1 WHERE "type" ILIKE
'SCIM%';
```

2. Ensure that the query above returns a result.
3. Show all users managed through the SCIM integration identified in the previous query that have a password set:

```sql
DESCRIBE SECURITY INTEGRATION <security_integration>
->> SELECT "property_value" AS SCIM_ROLE FROM $1 WHERE "property" =
'RUN_AS_ROLE'
->>
SELECT NAME
FROM SNOWFLAKE.ACCOUNT_USAGE.USERS
WHERE
HAS_PASSWORD
AND OWNER IN (SELECT SCIM_ROLE FROM $1)
AND DELETED_ON IS NULL
AND NOT DISABLED;
```

4. Ensure that the query above does not return any results. An exception should be allowed for a the break-glass SSO user which needs to be able to log-in with a Snowflake password and MFA (or with a key pair).

**Required privileges:**

Running the query requires the SECURITY_VIEWER role on the Snowflake database.

**Verification**

SQL audit output returns zero active SCIM-managed users with a Snowflake password (`HAS_PASSWORD = TRUE`) set (or SCIM is not used).

# 3 Logging and Monitoring
## 3.9 Conduct Audit Log Reviews

### Description

Conduct reviews of audit logs to detect anomalies or abnormal events that could indicate a potential threat. Conduct reviews on a weekly, or more frequent, basis.


### Rationale

Logs may contain indications of compromise, so it's important to review logs regularly to detect and stop unauthorized or destructive actions from taking place in your systems.

### Audit

---

### 3.9.45 Ensure monitoring and alerting exist for ACCOUNTADMIN and SECURITYADMIN role grants
**Platform:** Snowflake

**Rationale:** Every new ACCOUNTADMIN and SECURITYADMIN role assignment increases the attack surface of a Snowflake environment. It may also indicate unauthorized privilege escalation performed by a threat actor. If monitoring for ACCOUNTADMIN role assignments is not configured, inappropriate or unauthorized ACCOUNTADMIN role access grants may be missed. The latter can lead to eventual security posture degradation or late detection of an ongoing security incident. The same logic applies to the SECURITYADMIN role.

**External Reference:** CIS Snowflake Foundations Benchmark v2.0.1, Section 2.1

**Evidence**

**From Snowsight / SnowSQL:**

Confirm that Trust Center, or your security monitoring and alerting solution is configured to generate alerts on new ACCOUNTADMIN and SECURITYADMIN role assignments.

**Verification**

Evidence of Snowflake Alerts / SIEM rules confirms active monitoring and alerting whenever `ACCOUNTADMIN` or `SECURITYADMIN` roles are granted.

---

### 3.9.46 Ensure monitoring and alerting exist for MANAGE GRANTS privilege grants
**Platform:** Snowflake

**Rationale:** Every new role granted the MANAGE GRANTS privilege increases the attack surface of a Snowflake environment. It may also indicate unauthorized privilege escalation performed by a threat actor. If monitoring for MANAGE GRANTS privilege grants is not configured, inappropriate or unauthorized MANAGE GRANTS privilege grants may be missed. The latter can lead to eventual security posture degradation or late detection of an ongoing security incident.

**External Reference:** CIS Snowflake Foundations Benchmark v2.0.1, Section 2.2

**Evidence**

**From Snowsight / SnowSQL:**

Confirm that Trust Center, or your security monitoring and alerting solution is configured to generate alerts on new MANAGE GRANTS  privilege grants.

**Verification**

Evidence of Snowflake Alerts / SIEM rules confirms active monitoring and alerting whenever the `MANAGE GRANTS` privilege is granted.

---

### 3.9.47 Ensure monitoring and alerting exist for password sign-in without MFA
**Platform:** Snowflake

**Rationale:** MFA mitigates security threats of users creating weak passwords and user passwords being stolen or accidentally leaked.

**External Reference:** CIS Snowflake Foundations Benchmark v2.0.1, Section 2.3

**Evidence**

**From Snowsight / SnowSQL:**

Confirm that Trust Center, or your security monitoring and alerting solution is configured to generate alerts on new password sign-in without MFA events.

**Verification**

Evidence of Snowflake Alerts / SIEM rules confirms active monitoring and alerting for password sign-in events without MFA.

---

### 3.9.48 Ensure monitoring and alerting exist for creation, update and deletion of security integrations
**Platform:** Snowflake

**Rationale:** Creation of an unauthorized security integration, in case of SCIM, can lead to creation of rogue Snowflake users. Incase of SSO, it can lead to hijacking of existing Snowflake users through rogue authentication flow. Update or deletion of an existing security integration can lead to weakening security posture of that integration or denial of service, e.g. when users cannot sign into Snowflake accounts due to broken SSO authentication flow.

**External Reference:** CIS Snowflake Foundations Benchmark v2.0.1, Section 2.4

**Evidence**

**From Snowsight / SnowSQL:**

Confirm that Trust Center, or your security monitoring and alerting solution is configured to generate alerts on new security integration creation, update and deletion events.

**Verification**

Evidence of Snowflake Alerts / SIEM rules confirms active monitoring and alerting for creation, alteration, and deletion of security integrations.

---

### 3.9.49 Ensure monitoring and alerting exist for changes to network policies and associated objects
**Platform:** Snowflake

**Rationale:** Creation and application of unauthorized network policies can weaken access control through expansion of the allowed source IP addresses, or lead to a denial of service through blocklisting legitimate source IP addresses. Unauthorized changes and deletions of existing network policies can lead to the same undesirable results.

**External Reference:** CIS Snowflake Foundations Benchmark v2.0.1, Section 2.5

**Evidence**

**From Snowsight / SnowSQL:**

Confirm that Trust Center, or your security monitoring and alerting solution is configured to generate alerts on new network policy creation, update and deletion events.

**Verification**

Evidence of Snowflake Alerts / SIEM rules confirms active monitoring and alerting for changes to network policies and associated network rules/objects.

---

### 3.9.50 Ensure monitoring and alerting exist for SCIM token creation
**Platform:** Snowflake

**Rationale:** SCIM access tokens generated without proper authorization may be used for configuring rogue SCIM integrations. Such SCIM integrations can then be used for provisioning rogue users that through existing roles are granted unauthorized access to Snowflake data and other objects.

**External Reference:** CIS Snowflake Foundations Benchmark v2.0.1, Section 2.6

**Evidence**

**From Snowsight / SnowSQL:**

Confirm that Trust Center, or your security monitoring and alerting solution is configured to generate alerts on new security SCIM access token events.

**Verification**

Evidence of Snowflake Alerts / SIEM rules confirms active monitoring and alerting for SCIM access token creation events.

---

### 3.9.51 Ensure monitoring and alerting exists for new share exposures
**Platform:** Snowflake

**Rationale:** A share exposed to another Snowflake account can be used for data exfiltration.

**External Reference:** CIS Snowflake Foundations Benchmark v2.0.1, Section 2.7

**Evidence**

**From Snowsight / SnowSQL:**

Confirm that Trust Center, or your security monitoring and alerting solution is configured to generate alerts on new share exposures.

**Verification**

Evidence of Snowflake Alerts / SIEM rules confirms active monitoring and alerting for new Snowflake data share exposures.

---

### 3.9.52 Ensure monitoring and alerting exists for changes to authentication policies and associated objects
**Platform:** Snowflake

**Rationale:** Changes to authentication policies could weaken the account’s authentication requirements, such as relaxing restrictions on allowed driver versions and client applications and requirements when authenticating with Programmatic Access Tokens or Workload Identity Federation.

**External Reference:** CIS Snowflake Foundations Benchmark v2.0.1, Section 2.9

**Evidence**

**From Snowsight / SnowSQL:**

Confirm that Trust Center, or your own security monitoring and alerting solution, is configured to generate alerts on authentication policy changes.

**Verification**

Evidence of Snowflake Alerts / SIEM rules confirms active monitoring and alerting for changes to authentication policies and associated objects.

# 5 Storage
## 5.4 Encrypt Confidential Data at Rest

### Description

Encrypt confidential data at rest on servers, applications, and databases. Storage-layer encryption, also known as server-side encryption, meets the minimum requirement of this Safeguard. Additional encryption methods may include application-layer encryption, also known as client-side encryption, where access to the data storage device(s) does not permit access to the plain-text data.


### Rationale

Encryption at rest protects against some risks of unauthorized access to data, for example insecure disposal and reuse of storage media.

### Audit

---

### 5.4.5 Ensure AES encryption key size used to encrypt files stored in internal stages is set to 256 bits
**Platform:** Snowflake

**Rationale:** The field of cryptanalysis is continuously advancing and new vulnerabilities and attacks are discovered that obsolete cryptographic primitives that once were considered secure. The 128-bit long AES encryption keys are still considered secure today and there are no strong reasons to believe this will change soon. Usage of the 256-bit long AES encryption keys today is generally recommended out of an abundance of caution.

**External Reference:** CIS Snowflake Foundations Benchmark v2.0.1, Section 4.2

**Evidence**

**From Snowsight / SnowSQL:**

In a Snowsight worksheet or using the SnowSQL CLI:
1. Check length of the AES encryption keys used to encrypt data uploaded to internal stages:

```sql
SHOW PARAMETERS LIKE 'CLIENT_ENCRYPTION_KEY_SIZE' IN ACCOUNT;
```

2. Ensure that value is set to 256.

**Verification**

SQL audit output confirms that the account parameter `CLIENT_ENCRYPTION_KEY_SIZE` is set to `256`.

## 5.5 Configure Data Access Control Lists

### Description

Configure data access control lists based on a user’s need to know. Apply data access control lists, also known as access permissions, to local and remote file systems, databases, and applications.


### Rationale

The principle of least privilege reduces the risk of unauthorized actions being taken in your systems.

### Audit

---

### 5.5.15 Ensure that the REQUIRE_STORAGE_INTEGRATION_FOR_STAGE_CREATION account parameter is set to true
**Platform:** Snowflake

**Rationale:** Using storage integration removes the need to supply credentials when creating external stages or when loading or unloading data. This reduces the risk of those credentials being leaked and data compromised. Requiring a storage integration when creating a new stage reduces the risk or data exfiltration by accidentally exporting sensitive data to an external stage that does not have the appropriate network security, access control, or encryption security and is not approved by the organization’s security team.

**External Reference:** CIS Snowflake Foundations Benchmark v2.0.1, Section 4.5

**Evidence**

**From Snowsight / SnowSQL:**

In the Snowsight UI or from the SnowSQL CLI:
1. List the value of the REQUIRE_STORAGE_INTEGRATION_FOR_STAGE_CREATION parameter:

```sql
SHOW PARAMETERS LIKE 'REQUIRE_STORAGE_INTEGRATION_FOR_STAGE_CREATION' IN
ACCOUNT;
```

2. Ensure that the parameter is set to true;

**Verification**

SQL audit output confirms that the account parameter `REQUIRE_STORAGE_INTEGRATION_FOR_STAGE_CREATION` is set to `true`.

---

### 5.5.16 Ensure that the REQUIRE_STORAGE_INTEGRATION_FOR_STAGE_OPERATION account parameter is set to true
**Platform:** Snowflake

**Rationale:** Using storage integration removes the need to supply credentials when loading and unloading data from external stages or when loading or unloading data to a private cloud storage location. This reduces the risk of data exfiltration by accidentally exporting sensitive data to an external stage that does not have the appropriate network security, access control, or encryption security and is not approved by the organization’s security team.

**External Reference:** CIS Snowflake Foundations Benchmark v2.0.1, Section 4.6

**Evidence**

**From Snowsight / SnowSQL:**

In a Snowsight worksheet or from the SnowSQL CLI:
1. List the value of the REQUIRE_STORAGE_INTEGRATION_FOR_STAGE_OPERATION parameter:

```sql
SHOW PARAMETERS LIKE 'REQUIRE_STORAGE_INTEGRATION_FOR_STAGE_OPERATION' IN
ACCOUNT;
```

2. Ensure that the parameter is set to true.

**Verification**

SQL audit output confirms that the account parameter `REQUIRE_STORAGE_INTEGRATION_FOR_STAGE_OPERATION` is set to `true`.

---

### 5.5.17 Ensure that all external stages have storage integrations
**Platform:** Snowflake

**Rationale:** Using storage integration removes the need to supply credentials when creating external stages or when loading or unloading data. This reduces the risk of those credentials being leaked and data compromised. Additionally, security administrators creating storage integration can constrain CSP storage locations allowed to be used as destinations in external stages. This further reduces the risk of data being leaked or compromised.

**External Reference:** CIS Snowflake Foundations Benchmark v2.0.1, Section 4.7

**Evidence**

**From Snowsight / SnowSQL:**

In a Snowsight worksheet or through the SnowSQL CLI:
1. List all external stages that do not have a storage integration: SELECT STAGE_NAME, STAGE_SCHEMA AS SCHEMA_NAME, STAGE_CATALOG AS DATABASE_NAME FROM SNOWFLAKE.ACCOUNT_USAGE.STAGES WHERE STAGE_TYPE ILIKE 'External Named' AND STORAGE_INTEGRATION IS NULL AND DELETED IS NULL ORDER BY STAGE_NAME;
2. Ensure that the query above returns no results.

**Required privileges:**

To run the query above, the caller needs the: USAGE privilege on every external stage in an account. USAGE privilege on the parenting schema of every external stage in an account. USAGE privilege on the parenting database of every external stage in an account

**Verification**

SQL audit output returns zero external stages lacking an associated `STORAGE_INTEGRATION`.

## 5.6 Establish and Maintain a Secure Configuration Process

### Description

Establish and maintain a secure configuration process for enterprise assets (end-user devices, including portable and mobile, non-computing/IoT devices, and servers) and software (operating systems and applications). Review and update documentation annually, or when significant enterprise changes occur that could impact this Safeguard.


### Rationale

"This CIS Control provides guidance for securing hardware and software. As delivered by the CSP, the default configurations for operating systems and applications are normally geared toward ease-of-deployment and ease-of-use -- not security. Basic controls, open services and ports, default accounts or passwords, older (vulnerable) protocols, pre-installation of unneeded software -- all can be exploitable in their default state. Even if a strong initial configuration is developed and deployed in the cloud, it must be continually managed to avoid configuration drift as software is updated or patched, new security vulnerabilities are reported, and configurations are “tweaked” to allow the installation of new software or to support new operational requirements. If not, attackers will find opportunities to exploit both network- accessible services and client software."

### Audit

---

### 5.6.3 Ensure that the PREVENT_UNLOAD_TO_INLINE_URL account parameter is set to true
**Platform:** Snowflake

**Rationale:** Direct data unloading can be employed by threat actors to exfiltrate sensitive data from Snowflake to a supported external storage location of their choice. A well-intended employee with a legitimate business task can unknowingly unload data to publicly available storage locations and unintentionally leak it. Prevention of the direct data unloading reduces risk of data exfiltration and leakage. Setting the PREVENT_UNLOAD_TO_INLINE_URL account parameter to true will prevent ad hoc data unload operations to external cloud storage locations (i.e. through COPY INTO <location> statements that specify the cloud storage URL and access settings directly in the statement).

**External Reference:** CIS Snowflake Foundations Benchmark v2.0.1, Section 4.8

**Evidence**

**From Snowsight / SnowSQL:**

From a Snowsight worksheet or from the SnowSQL CLI:
1. List the value of the PREVENT_UNLOAD_TO_INLINE_URL account level parameter:

```sql
SHOW PARAMETERS LIKE 'PREVENT_UNLOAD_TO_INLINE_URL' IN ACCOUNT;
```

2. Ensure that PREVENT_UNLOAD_TO_INLINE_URL is set to true;

**Verification**

SQL audit output confirms that the account parameter `PREVENT_UNLOAD_TO_INLINE_URL` is set to `true`.
